// routes/tickets.js
//
// Online ticket sales for tickets.attlarp.gr (a separate static site on the same API and database).
//   Public    GET  /api/tickets/events            what is on sale, with seats left
//             POST /api/tickets/orders            buy as a portal user (cookie) or a guest; -> Viva checkout URL
//             GET  /api/tickets/orders/:token     the order page (tickets + QR once paid); the token is the key
//             POST /api/tickets/orders/:token/confirm   return-from-payment check, verified with Viva, never trusted from the browser
//             GET/POST /api/tickets/viva/webhook  Viva's verification handshake and payment events (public, no cookie/Origin)
//   Member    GET  /api/tickets/mine
//             GET  /api/tickets/archive           nights already played (published), with their partner credit
//             GET  /api/tickets/events/:id/invitation   the Keeper's invitation for this night, to an invited player only
//   Admin     /api/admin/tickets/*                events, ticket types, orders (per event and all), CSV, resend, receipt number,
//                                                 door check-in, test email
// Dates live on the admin Calendar's `events` row; this module only adds the selling side (see migration 0102).
const QRCode = require('qrcode');
const { makeLimiter } = require('../services/guards');
const { icsEvent, TicketError, createOrder, markPaid, confirmWithProvider, soldByType, plainTitle } = require('../services/tickets');
const { guestView } = require('../services/elysiumGuest');
const ticketMail = require('../services/ticketMail');

// "2026-05-30T19:00" / ISO -> Date; '' / null -> null; garbage -> 400
function when(v) {
  if (v === undefined || v === null || v === '') return null;
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) throw new TicketError(400, `Invalid date: ${v}`);
  return d;
}
const csvCell = (v) => {
  let s = v == null ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // guest-typed names must not run as spreadsheet formulas
  return `"${s.replace(/"/g, '""')}"`;
};

module.exports = async function (fastify, opts) {
  const { pool, log, authRequired, optionalAuth, requireAdmin } = opts;
  const provider = opts.provider || require('../services/viva');
  const sendEmail = opts.sendOrderEmail || ticketMail.sendOrderEmail;
  const buyLimiter = opts.buyLimiter || makeLimiter('tickets-buy', 15, 60_000);
  const readLimiter = opts.readLimiter || makeLimiter('tickets-read', 120, 60_000);
  const admin = { preHandler: [authRequired, requireAdmin] };

  const fail = (reply, e) => {
    if (e instanceof TicketError) return reply.status(e.status).send({ error: e.message });
    log.err('Tickets error', { message: e.message, stack: e.stack });
    return reply.status(500).send({ error: 'Something went wrong' });
  };

  const byToken = async (token) => (await pool.query('SELECT * FROM ticket_orders WHERE public_token = ?', [String(token).slice(0, 32)]))[0][0];

  // The confirmation goes out once per order. The claim is a conditional UPDATE, so when the buyer's return page and
  // Viva's webhook arrive together only one of them gets to send; a failed send releases the claim for the next try.
  // ponytail: a crash between claim and send loses that email until the admin presses "resend".
  const afterPaid = async (orderId) => {
    const [claim] = await pool.query("UPDATE ticket_orders SET emailed_at = NOW() WHERE id = ? AND status = 'paid' AND emailed_at IS NULL", [orderId]);
    if (!claim.affectedRows) return;
    if (!(await sendEmail(pool, orderId))) await pool.query('UPDATE ticket_orders SET emailed_at = NULL WHERE id = ?', [orderId]);
  };

  async function eventTypes(teId, { all = false } = {}) {
    const [types] = await pool.query(
      `SELECT id, name, description, price_cents, capacity, sort_order, active FROM ticket_types
       WHERE ticket_event_id = ? ${all ? '' : 'AND active = 1'} ORDER BY sort_order, id`, [teId]);
    const sold = await soldByType(pool, types.map((t) => t.id));
    return types.map((t) => ({ ...t, sold: sold[t.id], left: t.capacity == null ? null : Math.max(0, t.capacity - sold[t.id]) }));
  }

  async function orderView(o) {
    const full = await ticketMail.loadOrder(pool, o.id);
    const [items] = await pool.query(
      `SELECT tt.name, i.qty, i.unit_price_cents FROM ticket_order_items i JOIN ticket_types tt ON tt.id = i.ticket_type_id WHERE i.order_id = ?`, [o.id]);
    const paid = full.status === 'paid';
    const tickets = paid ? await Promise.all(full.tickets.map(async (k) => ({
      code: k.code, type: k.type_name, checked_in: !!k.checked_in_at, qr: await QRCode.toDataURL(k.code, { margin: 1, width: 320 }),
    }))) : [];
    return {
      token: full.public_token, status: full.status, name: full.name, email: full.email, emailed: !!full.emailed_at, total_cents: full.total_cents, expires_at: full.expires_at,
      receipt_ref: full.receipt_ref, items, tickets, calendar_url: full.calendar_url,
      event: { id: full.ticket_event_id, title: full.title, starts_at: full.starts_at, ends_at: full.ends_at, location: full.location, location_url: full.location_url },
    };
  }

  // ------------------------------------------------------------ public

  fastify.get('/api/tickets/events', { preHandler: [readLimiter] }, async (req, reply) => {
    try {
      const [rows] = await pool.query(
        `SELECT te.id, te.location, te.location_url, te.partner, te.ends_at, te.max_per_order, te.sales_open_at, te.sales_close_at,
                e.id AS event_id, e.title, e.date AS starts_at, e.description, e.is_elysium,
                (SELECT ei.published_at IS NOT NULL FROM elysium_invitations ei WHERE ei.event_id = e.id) AS has_invitation,
                (te.sales_open_at IS NULL OR te.sales_open_at <= NOW()) AS opened, (COALESCE(te.sales_close_at, e.date) >= NOW()) AS not_closed
         FROM ticket_events te JOIN events e ON e.id = te.event_id
         WHERE te.published = 1 AND COALESCE(te.ends_at, e.date) >= NOW() ORDER BY e.date`);
      const events = [];
      for (const r of rows) {
        const types = await eventTypes(r.id);
        events.push({
          ...r, title: plainTitle(r.title), is_elysium: !!r.is_elysium, has_invitation: !!r.has_invitation,
          opened: !!r.opened, not_closed: !!r.not_closed, on_sale: !!r.opened && !!r.not_closed, types,
        });
      }
      return { events };
    } catch (e) { return fail(reply, e); }
  });

  // Nights already played. Attendance stays in the admin view.
  fastify.get('/api/tickets/archive', { preHandler: [readLimiter] }, async (req, reply) => {
    try {
      const [rows] = await pool.query(
        `SELECT te.id, te.location, te.partner, e.title, e.date AS starts_at, e.description, e.is_elysium
         FROM ticket_events te JOIN events e ON e.id = te.event_id
         WHERE te.published = 1 AND COALESCE(te.ends_at, e.date) < NOW() ORDER BY e.date DESC LIMIT 100`);
      return { events: rows.map((r) => ({ ...r, title: plainTitle(r.title), is_elysium: !!r.is_elysium })) };
    } catch (e) { return fail(reply, e); }
  });

  // "Add to calendar" for a night, before or after buying: a .ics file (Apple, Outlook, Google import).
  fastify.get('/api/tickets/events/:id/calendar.ics', { preHandler: [readLimiter] }, async (req, reply) => {
    try {
      const [[r]] = await pool.query(
        `SELECT te.id, te.location, te.ends_at, e.title, e.date AS starts_at FROM ticket_events te JOIN events e ON e.id = te.event_id
         WHERE te.id = ? AND te.published = 1`, [Number(req.params.id)]);
      if (!r) throw new TicketError(404, 'Event not found');
      const base = (process.env.TICKETS_BASE_URL || 'https://tickets.attlarp.gr').replace(/\/$/, '');
      return reply.header('Content-Type', 'text/calendar; charset=utf-8').header('Content-Disposition', 'attachment; filename="athens-through-time.ics"')
        .send(icsEvent({ uid: `night-${r.id}`, title: plainTitle(r.title), start: r.starts_at, end: r.ends_at, location: r.location, url: `${base}/event/${r.id}` }));
    } catch (e) { return fail(reply, e); }
  });

  // The in-character side of the night. Same rule as the portal (services/elysiumGuest.js): only an invited
  // player reads the letter; the barred and the blood-hunted learn that they are not welcome, never where.
  // Buying a ticket is not affected: the invitation is fiction, the seat at the venue is real.
  fastify.get('/api/tickets/events/:id/invitation', { preHandler: [readLimiter, authRequired] }, async (req, reply) => {
    try {
      const [[te]] = await pool.query('SELECT event_id FROM ticket_events WHERE id = ? AND published = 1', [Number(req.params.id)]);
      if (!te) throw new TicketError(404, 'Event not found');
      const { inv, character, status } = await guestView(pool, te.event_id, req.user.id);
      reply.header('Cache-Control', 'no-store');
      return {
        status,
        character: character ? { name: character.name, clan: character.clan } : null,
        invitation: status === 'invited' ? {
          name: inv.name, location: inv.location, salutation: inv.salutation, body: inv.body,
          dress_code: inv.dress_code, signature: inv.signature,
        } : null,
      };
    } catch (e) { return fail(reply, e); }
  });

  fastify.post('/api/tickets/orders', { preHandler: [buyLimiter, optionalAuth] }, async (req, reply) => {
    try {
      const b = req.body || {};
      let order = await createOrder(pool, {
        ticketEventId: Number(b.ticket_event_id), items: b.items, name: b.name || req.user?.display_name,
        email: b.email || req.user?.email, phone: b.phone, userId: req.user?.id, locale: b.locale, clientKey: b.client_key,
      });
      if (order.status === 'paid') return { token: order.public_token, paid: true };
      if (order.status !== 'pending') return reply.status(409).send({ error: 'This order is no longer open. Please start again.' }); // a retried key whose hold was released

      if (order.provider_order_code) { // the same submit again: same payment page
        return { token: order.public_token, checkout_url: provider.checkoutUrl(order.provider_order_code) };
      }
      if (order.total_cents === 0) { // free ticket: no payment step
        if (await markPaid(pool, order.id, null)) await afterPaid(order.id);
        return { token: order.public_token, paid: true };
      }

      const release = () => pool.query("UPDATE ticket_orders SET status = 'expired', expires_at = NOW() WHERE id = ? AND status = 'pending'", [order.id]);
      if (!provider.configured()) { await release(); return reply.status(503).send({ error: 'Online payments are not available yet' }); }
      let code;
      try {
        const full = await ticketMail.loadOrder(pool, order.id);
        code = await provider.createPaymentOrder({
          amountCents: order.total_cents, email: order.email, fullName: order.name, phone: order.phone, lang: order.locale,
          customerTrns: `${full.title} - Athens Through Time`, merchantTrns: `ATT-${order.id}`,
        });
        await pool.query('UPDATE ticket_orders SET provider_order_code = ? WHERE id = ?', [code, order.id]);
      } catch (e) {
        log.err('Viva order creation failed', { order_id: order.id, message: e.message, status: e.response?.status, body: e.response?.data });
        await release();
        return reply.status(502).send({ error: 'The payment service did not answer. Please try again in a moment.' });
      }
      return { token: order.public_token, checkout_url: provider.checkoutUrl(code) };
    } catch (e) { return fail(reply, e); }
  });

  fastify.get('/api/tickets/orders/:token', { preHandler: [readLimiter] }, async (req, reply) => {
    try {
      const o = await byToken(req.params.token);
      if (!o) return reply.status(404).send({ error: 'Order not found' });
      return await orderView(o);
    } catch (e) { return fail(reply, e); }
  });

  // The page Viva sends the buyer back to calls this with the transaction id from the URL (?t=).
  // That id is only a claim: it is read back from Viva before anything is marked paid.
  fastify.post('/api/tickets/orders/:token/confirm', { preHandler: [readLimiter] }, async (req, reply) => {
    try {
      const o = await byToken(req.params.token);
      if (!o) return reply.status(404).send({ error: 'Order not found' });
      if (o.status !== 'paid') {
        const txn = String(req.body?.t || '').slice(0, 64);
        let r;
        try { r = await confirmWithProvider(pool, o, txn, provider); } catch (e) {
          log.err('Viva transaction lookup failed', { order_id: o.id, message: e.message });
          return reply.status(502).send({ error: 'Could not reach the payment service yet' });
        }
        if (r.first) await afterPaid(o.id);
      }
      return await orderView(await byToken(req.params.token));
    } catch (e) { return fail(reply, e); }
  });

  fastify.get('/api/tickets/viva/webhook', async (req, reply) => {
    try { return { Key: await provider.getWebhookKey() }; } catch (e) {
      log.err('Viva webhook key failed', { message: e.message });
      return reply.status(502).send({ error: 'unavailable' });
    }
  });

  fastify.post('/api/tickets/viva/webhook', async (req, reply) => {
    const body = req.body || {};
    const d = body.EventData || {};
    try {
      if (body.EventTypeId === 1796 && d.OrderCode) { // Transaction Payment Created
        const [[o]] = await pool.query('SELECT * FROM ticket_orders WHERE provider_order_code = ?', [String(d.OrderCode)]);
        if (o) {
          const r = await confirmWithProvider(pool, o, d.TransactionId, provider);
          if (r.first) await afterPaid(o.id);
          else if (r.paid && !o.emailed_at) await afterPaid(o.id); // an earlier email attempt failed
        }
      } else if (body.EventTypeId === 1797) { // reversal: refunds are decided by a person (Admin > Tickets)
        log.warn('Viva reversal event', { order_code: d.OrderCode, txn: d.TransactionId });
      }
      return { ok: true };
    } catch (e) {
      log.err('Viva webhook failed', { message: e.message }); // 5xx: Viva retries
      return reply.status(500).send({ error: 'retry' });
    }
  });

  fastify.get('/api/tickets/mine', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      const [rows] = await pool.query("SELECT id FROM ticket_orders WHERE user_id = ? AND status = 'paid' ORDER BY paid_at DESC LIMIT 50", [req.user.id]);
      const orders = [];
      for (const r of rows) orders.push(await orderView({ id: r.id }));
      return { orders };
    } catch (e) { return fail(reply, e); }
  });

  // ------------------------------------------------------------ admin

  fastify.get('/api/admin/tickets/overview', admin, async (req, reply) => {
    try {
      const [rows] = await pool.query(
        `SELECT te.*, e.title, e.date AS starts_at,
           (SELECT COUNT(*) FROM tickets t JOIN ticket_orders o ON o.id = t.order_id WHERE o.ticket_event_id = te.id AND o.status = 'paid') AS seats_sold,
           (SELECT COUNT(*) FROM tickets t JOIN ticket_orders o ON o.id = t.order_id WHERE o.ticket_event_id = te.id AND o.status = 'paid' AND t.checked_in_at IS NOT NULL) AS checked_in,
           (SELECT COALESCE(SUM(total_cents), 0) FROM ticket_orders o WHERE o.ticket_event_id = te.id AND o.status = 'paid') AS revenue_cents,
           (SELECT COUNT(*) FROM ticket_orders o WHERE o.ticket_event_id = te.id AND o.status = 'paid' AND o.receipt_ref IS NULL) AS needs_receipt,
           (SELECT COUNT(*) FROM event_attendance a WHERE a.event_id = te.event_id AND a.present = 1) AS marked_present,
           (SELECT COUNT(*) FROM event_attendance a WHERE a.event_id = te.event_id AND a.present = 0) AS marked_absent
         FROM ticket_events te JOIN events e ON e.id = te.event_id ORDER BY e.date DESC`);
      for (const r of rows) { r.title = plainTitle(r.title); r.types = await eventTypes(r.id, { all: true }); }
      // calendar events that are not on sale yet: the picker for "sell tickets for this event"
      const [available] = await pool.query(
        'SELECT e.id, e.title, e.date FROM events e WHERE e.date >= NOW() - INTERVAL 1 DAY AND e.id NOT IN (SELECT event_id FROM ticket_events) ORDER BY e.date');
      for (const a of available) a.title = plainTitle(a.title);
      return { events: rows, calendar_events: available, smtp_ready: !!(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS), payments_ready: provider.configured(), viva_env: provider.env?.() || null };
    } catch (e) { return fail(reply, e); }
  });

  const EVENT_FIELDS = {
    location: (v) => String(v || '').slice(0, 255) || null,
    location_url: (v) => {
      const s = String(v || '').trim().slice(0, 500);
      if (s && !/^https:\/\/[^\s"'<>]+$/.test(s)) throw new TicketError(400, 'The map link must be an https:// address');
      return s || null; // it ends up as a link in the shop and the email
    },
    ends_at: when, sales_open_at: when, sales_close_at: when,
    max_per_order: (v) => { const n = Number(v); if (!Number.isInteger(n) || n < 1 || n > 50) throw new TicketError(400, 'max_per_order must be 1-50'); return n; },
    published: (v) => (v ? 1 : 0),
    partner: (v) => String(v || '').trim().slice(0, 120) || null,
    attendance: (v) => { if (v === null || v === '' || v === undefined) return null; const n = Number(v); if (!Number.isInteger(n) || n < 0 || n > 100000) throw new TicketError(400, 'Invalid attendance'); return n; },
  };
  const TYPE_FIELDS = {
    name: (v) => { const s = String(v || '').trim().slice(0, 120); if (!s) throw new TicketError(400, 'Name is required'); return s; },
    description: (v) => String(v || '').slice(0, 500) || null,
    price_cents: (v) => { const n = Number(v); if (!Number.isInteger(n) || n < 0 || n > 1_000_000) throw new TicketError(400, 'Invalid price'); return n; },
    capacity: (v) => { if (v === null || v === '' || v === undefined) return null; const n = Number(v); if (!Number.isInteger(n) || n < 0) throw new TicketError(400, 'Invalid capacity'); return n; },
    sort_order: (v) => Number(v) || 0,
    active: (v) => (v ? 1 : 0),
  };
  const setClause = (body, spec) => {
    const cols = []; const vals = [];
    for (const [k, fn] of Object.entries(spec)) if (k in body) { cols.push(`${k} = ?`); vals.push(fn(body[k])); }
    if (!cols.length) throw new TicketError(400, 'Nothing to change');
    return { sql: cols.join(', '), vals };
  };

  fastify.post('/api/admin/tickets/events', admin, async (req, reply) => {
    try {
      const b = req.body || {};
      const [[ev]] = await pool.query('SELECT id FROM events WHERE id = ?', [Number(b.event_id)]);
      if (!ev) throw new TicketError(400, 'Choose an event from the Calendar');
      const body = { max_per_order: 6, published: 0, ...b };
      const { sql, vals } = setClause(body, EVENT_FIELDS);
      try {
        const [r] = await pool.query(`INSERT INTO ticket_events SET event_id = ?, ${sql}`, [ev.id, ...vals]);
        return { id: r.insertId };
      } catch (e) {
        if (e.code === 'ER_DUP_ENTRY') throw new TicketError(409, 'This event already has a ticket page');
        throw e;
      }
    } catch (e) { return fail(reply, e); }
  });

  fastify.patch('/api/admin/tickets/events/:id', admin, async (req, reply) => {
    try {
      const { sql, vals } = setClause(req.body || {}, EVENT_FIELDS);
      const [r] = await pool.query(`UPDATE ticket_events SET ${sql} WHERE id = ?`, [...vals, Number(req.params.id)]);
      if (!r.affectedRows) throw new TicketError(404, 'Not found');
      return { ok: true };
    } catch (e) { return fail(reply, e); }
  });

  fastify.post('/api/admin/tickets/events/:id/types', admin, async (req, reply) => {
    try {
      const { sql, vals } = setClause({ capacity: null, sort_order: 0, active: 1, ...(req.body || {}) }, TYPE_FIELDS);
      if (!(req.body && 'name' in req.body && 'price_cents' in req.body)) throw new TicketError(400, 'Name and price are required');
      const [[te]] = await pool.query('SELECT id FROM ticket_events WHERE id = ?', [Number(req.params.id)]);
      if (!te) throw new TicketError(404, 'Not found');
      const [r] = await pool.query(`INSERT INTO ticket_types SET ticket_event_id = ?, ${sql}`, [te.id, ...vals]);
      return { id: r.insertId };
    } catch (e) { return fail(reply, e); }
  });

  fastify.patch('/api/admin/tickets/types/:id', admin, async (req, reply) => {
    try {
      const { sql, vals } = setClause(req.body || {}, TYPE_FIELDS);
      const [r] = await pool.query(`UPDATE ticket_types SET ${sql} WHERE id = ?`, [...vals, Number(req.params.id)]);
      if (!r.affectedRows) throw new TicketError(404, 'Not found');
      return { ok: true };
    } catch (e) { return fail(reply, e); }
  });

  const ORDER_COLS = `o.id, o.ticket_event_id, o.status, o.name, o.email, o.phone, o.user_id, o.total_cents, o.receipt_ref, o.provider_txn_id, o.paid_at, o.emailed_at, o.created_at,
      (SELECT c.name FROM characters c WHERE c.user_id = o.user_id ORDER BY (COALESCE(c.is_ex, 0) + COALESCE(c.is_deceased, 0)), c.id LIMIT 1) AS character_name,
      (SELECT GROUP_CONCAT(CONCAT(i.qty, 'x ', tt.name) SEPARATOR ', ') FROM ticket_order_items i JOIN ticket_types tt ON tt.id = i.ticket_type_id WHERE i.order_id = o.id) AS items,
      (SELECT COUNT(*) FROM tickets t WHERE t.order_id = o.id) AS seats,
      (SELECT COUNT(*) FROM tickets t WHERE t.order_id = o.id AND t.checked_in_at IS NOT NULL) AS checked_in`;

  // Every purchase across all nights, newest first: the admin's "past purchases" ledger. q matches name, email,
  // order number or receipt; status=paid|refunded|pending|no_receipt.
  fastify.get('/api/admin/tickets/orders', admin, async (req, reply) => {
    try {
      const where = ["o.status IN ('paid', 'refunded', 'pending')"]; const vals = [];
      const st = String(req.query?.status || '');
      if (st === 'no_receipt') where.push("o.status = 'paid' AND o.receipt_ref IS NULL");
      else if (['paid', 'refunded', 'pending'].includes(st)) { where.push('o.status = ?'); vals.push(st); }
      const q = String(req.query?.q || '').trim().slice(0, 100);
      if (q) {
        where.push('(o.name LIKE ? OR o.email LIKE ? OR o.receipt_ref LIKE ? OR o.id = ?)');
        vals.push(`%${q}%`, `%${q}%`, `%${q}%`, Number(q.replace(/^#/, '')) || 0);
      }
      const [orders] = await pool.query(
        `SELECT ${ORDER_COLS}, e.title AS event_title, e.date AS event_date FROM ticket_orders o
         JOIN ticket_events te ON te.id = o.ticket_event_id JOIN events e ON e.id = te.event_id
         WHERE ${where.join(' AND ')} ORDER BY o.id DESC LIMIT 300`, vals);
      for (const o of orders) o.event_title = plainTitle(o.event_title);
      return { orders };
    } catch (e) { return fail(reply, e); }
  });

  // ---- attendance: who was at a night (events.id). Every character a player ever had, with a face and their mark.
  // Old ones are included on purpose (died, left, retired during the season but were there earlier); `status`
  // says why, and the active ones come first. Only hidden characters are left out.
  fastify.get('/api/admin/tickets/attendance/:eventId', admin, async (req, reply) => {
    try {
      const eventId = Number(req.params.eventId);
      const [[ev]] = await pool.query('SELECT id FROM events WHERE id = ?', [eventId]);
      if (!ev) throw new TicketError(404, 'Night not found');
      const [rows] = await pool.query(
        `SELECT c.id, c.name, c.clan, COALESCE(c.avatar_url_thumb, c.avatar_url, c.image_url) AS photo, a.present,
           CASE WHEN COALESCE(c.is_deceased, 0) = 1 THEN 'deceased' WHEN COALESCE(c.is_exiled, 0) = 1 THEN 'exiled'
                WHEN COALESCE(c.is_left, 0) = 1 THEN 'left' WHEN COALESCE(c.is_ex, 0) = 1 THEN 'ex'
                WHEN c.user_id IS NULL THEN 'retired' ELSE 'active' END AS status
         FROM characters c LEFT JOIN event_attendance a ON a.character_id = c.id AND a.event_id = ?
         WHERE (c.user_id IS NOT NULL OR c.retired_user_id IS NOT NULL) AND COALESCE(c.is_hidden, 0) = 0
         ORDER BY (CASE WHEN COALESCE(c.is_deceased, 0) + COALESCE(c.is_exiled, 0) + COALESCE(c.is_left, 0) + COALESCE(c.is_ex, 0) = 0 AND c.user_id IS NOT NULL THEN 0 ELSE 1 END), c.name`, [eventId]);
      return { characters: rows.map((r) => ({ ...r, present: r.present == null ? null : !!r.present })) };
    } catch (e) { return fail(reply, e); }
  });

  // present: true | false | null (clear the mark). A bulk call (ids[]) sets many at once, e.g. "everyone present".
  fastify.put('/api/admin/tickets/attendance/:eventId', admin, async (req, reply) => {
    try {
      const eventId = Number(req.params.eventId);
      const b = req.body || {};
      const ids = [...new Set((Array.isArray(b.ids) ? b.ids : [b.character_id]).map(Number).filter((n) => Number.isInteger(n) && n > 0))];
      if (!ids.length || ids.length > 500) throw new TicketError(400, 'Choose characters');
      if (b.present !== true && b.present !== false && b.present !== null) throw new TicketError(400, 'present must be true, false or null');
      const [[ev]] = await pool.query('SELECT id FROM events WHERE id = ?', [eventId]);
      if (!ev) throw new TicketError(404, 'Night not found');
      if (b.present === null) {
        await pool.query('DELETE FROM event_attendance WHERE event_id = ? AND character_id IN (?)', [eventId, ids]);
      } else {
        await pool.query(
          `INSERT INTO event_attendance (event_id, character_id, present, marked_by)
           SELECT ?, c.id, ?, ? FROM characters c WHERE c.id IN (?)
           ON DUPLICATE KEY UPDATE present = VALUES(present), marked_by = VALUES(marked_by)`,
          [eventId, b.present ? 1 : 0, req.user.id, ids]);
      }
      return { ok: true };
    } catch (e) { return fail(reply, e); }
  });

  // The real confirmation template with made-up codes and a TEST banner, to any address; writes nothing.
  fastify.post('/api/admin/tickets/test-email', admin, async (req, reply) => {
    try {
      const to = String(req.body?.to || '').trim();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(to)) throw new TicketError(400, 'A valid email is required');
      const r = await (opts.sendTestEmail || ticketMail.sendTestEmail)(pool, to, req.body?.locale);
      log.info('Ticket test email sent', { by: req.user.id, accepted: r.accepted?.length || 0 });
      return { ok: true, ...r };
    } catch (e) {
      if (e instanceof TicketError) return fail(reply, e);
      log.err('Ticket test email failed', { message: e.message });
      return reply.status(502).send({ error: e.message });
    }
  });

  const ORDERS_SQL = `SELECT ${ORDER_COLS} FROM ticket_orders o WHERE o.ticket_event_id = ? AND o.status IN ('paid', 'refunded', 'pending') ORDER BY o.id DESC`;

  fastify.get('/api/admin/tickets/events/:id/orders', admin, async (req, reply) => {
    try { return { orders: (await pool.query(ORDERS_SQL, [Number(req.params.id)]))[0] }; } catch (e) { return fail(reply, e); }
  });

  fastify.get('/api/admin/tickets/events/:id/orders.csv', admin, async (req, reply) => {
    try {
      const [rows] = await pool.query(ORDERS_SQL, [Number(req.params.id)]);
      const head = ['order', 'status', 'name', 'email', 'phone', 'items', 'total_eur', 'paid_at', 'receipt', 'checked_in'];
      const lines = rows.filter((r) => r.status !== 'pending').map((r) => [
        r.id, r.status, r.name, r.email, r.phone, r.items, (r.total_cents / 100).toFixed(2), r.paid_at && new Date(r.paid_at).toISOString(), r.receipt_ref, `${r.checked_in}/${r.seats}`,
      ].map(csvCell).join(','));
      return reply.header('Content-Type', 'text/csv; charset=utf-8').header('Content-Disposition', `attachment; filename="orders-${Number(req.params.id)}.csv"`)
        .send('﻿' + [head.join(','), ...lines].join('\r\n')); // BOM so Excel reads the Greek names as UTF-8
    } catch (e) { return fail(reply, e); }
  });

  // the Smart register's receipt number, or a manual refund mark (the money itself is refunded in the Viva dashboard)
  fastify.patch('/api/admin/tickets/orders/:id', admin, async (req, reply) => {
    try {
      const b = req.body || {};
      const spec = {
        receipt_ref: (v) => String(v || '').trim().slice(0, 191) || null,
        status: (v) => { if (v !== 'refunded') throw new TicketError(400, 'Only "refunded" can be set by hand'); return v; },
      };
      const { sql, vals } = setClause(b, spec);
      const where = 'status' in b ? "id = ? AND status = 'paid'" : 'id = ?';
      const [r] = await pool.query(`UPDATE ticket_orders SET ${sql} WHERE ${where}`, [...vals, Number(req.params.id)]);
      if (!r.affectedRows) throw new TicketError(404, 'Not found, or not a paid order');
      return { ok: true };
    } catch (e) { return fail(reply, e); }
  });

  fastify.post('/api/admin/tickets/orders/:id/resend', admin, async (req, reply) => {
    try {
      const ok = await sendEmail(pool, Number(req.params.id));
      return ok ? { ok: true } : reply.status(502).send({ error: 'The email was not sent (check SMTP settings and the logs)' });
    } catch (e) { return fail(reply, e); }
  });

  // Door scanner: one code in, a verdict out. Always 200 so the scanner shows the verdict, not a network error.
  // ticket_event_id (optional): the night being checked; a valid ticket for another night is refused, not marked.
  fastify.post('/api/admin/tickets/checkin', admin, async (req, reply) => {
    try {
      const code = String(req.body?.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12);
      const [[t]] = await pool.query(
        `SELECT t.id, t.order_id, t.checked_in_at, o.status, o.name, o.ticket_event_id, tt.name AS type_name,
                (SELECT COUNT(*) FROM tickets x WHERE x.order_id = t.order_id) AS party,
                (SELECT COUNT(*) FROM tickets x WHERE x.order_id = t.order_id AND x.checked_in_at IS NOT NULL) AS party_in
         FROM tickets t JOIN ticket_orders o ON o.id = t.order_id JOIN ticket_types tt ON tt.id = t.ticket_type_id WHERE t.code = ?`, [code]);
      if (!t) return { result: 'unknown', code };
      const who = { code, name: t.name, type: t.type_name, order_id: t.order_id, party: t.party };
      if (t.status !== 'paid') return { result: 'void', ...who, party_in: t.party_in };
      const night = Number(req.body?.ticket_event_id) || null;
      if (night && night !== t.ticket_event_id) return { result: 'wrong_night', ...who, party_in: t.party_in };
      if (t.checked_in_at) return { result: 'already', at: t.checked_in_at, ...who, party_in: t.party_in };
      const [r] = await pool.query('UPDATE tickets SET checked_in_at = NOW(), checked_in_by = ? WHERE id = ? AND checked_in_at IS NULL', [req.user.id, t.id]);
      return r.affectedRows ? { result: 'ok', ...who, party_in: t.party_in + 1 } : { result: 'already', ...who, party_in: t.party_in }; // two scanners, one ticket
    } catch (e) { return fail(reply, e); }
  });
};
