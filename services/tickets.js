// services/tickets.js
//
// The rules of ticket sales, kept apart from the HTTP layer so they can be tested
// without a payment provider:
//   createOrder   prices the basket on the server and holds capacity for HOLD_MINUTES
//   markPaid      the one place an order becomes paid; idempotent, creates the seat codes
//   confirmWithProvider  asks the provider (server to server) whether a transaction really paid this order
//   googleCalendarUrl    "add to Google Calendar" link
//
// Capacity = paid seats + seats of pending orders whose hold has not run out. There is
// no cleanup job: an abandoned order simply stops counting when its expires_at passes.
const crypto = require('crypto');

const HOLD_MINUTES = 15;
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // no 0/O/1/I: read aloud at a door
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

class TicketError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

const newToken = () => crypto.randomBytes(16).toString('hex');
const newCode = () => Array.from(crypto.randomBytes(12), (b) => CODE_ALPHABET[b % 32]).join('');

const SOLD_SQL = `SELECT COALESCE(SUM(i.qty), 0) AS n FROM ticket_order_items i JOIN ticket_orders o ON o.id = i.order_id
  WHERE i.ticket_type_id = ? AND (o.status = 'paid' OR (o.status = 'pending' AND o.expires_at > NOW()))`;

// seats still free per type, for the public listing
async function soldByType(pool, typeIds) {
  const out = {};
  for (const id of typeIds) out[id] = Number((await pool.query(SOLD_SQL, [id]))[0][0].n);
  return out;
}

function cleanItems(items, max) {
  const merged = new Map();
  for (const it of Array.isArray(items) ? items : []) {
    const id = Number(it?.ticket_type_id);
    const qty = Number(it?.qty);
    if (!Number.isInteger(id) || id < 1 || !Number.isInteger(qty) || qty < 1) throw new TicketError(400, 'Invalid items');
    merged.set(id, (merged.get(id) || 0) + qty);
  }
  const total = [...merged.values()].reduce((a, b) => a + b, 0);
  if (!merged.size) throw new TicketError(400, 'Choose at least one ticket');
  if (total > max) throw new TicketError(400, `At most ${max} tickets per order`);
  return merged;
}

async function createOrder(pool, { ticketEventId, items, email, name, phone, userId, locale, clientKey }) {
  email = String(email || '').trim().toLowerCase();
  name = String(name || '').trim().slice(0, 191);
  if (!EMAIL_RE.test(email) || email.length > 255) throw new TicketError(400, 'A valid email is required');
  if (name.length < 2) throw new TicketError(400, 'Name is required');
  phone = String(phone || '').trim().slice(0, 40) || null;
  locale = locale === 'en' ? 'en' : 'el';
  clientKey = clientKey ? String(clientKey).slice(0, 64) : null;

  // `db` is the connection while one is held: querying the pool from inside a transaction can starve it
  const findByKey = async (db) => (clientKey ? (await db.query('SELECT * FROM ticket_orders WHERE client_key = ?', [clientKey]))[0][0] : null);
  const prior = await findByKey(pool); // a double submit: hand back the same order
  if (prior) return prior;

  const conn = await pool.getConnection();
  try {
    // READ COMMITTED for this transaction only: under the default REPEATABLE READ the first read below pins a
    // snapshot, and the capacity count after the row lock would not see an order committed while we waited.
    await conn.query('SET TRANSACTION ISOLATION LEVEL READ COMMITTED');
    await conn.beginTransaction();
    const [[te]] = await conn.query(
      `SELECT te.*, (te.sales_open_at IS NULL OR te.sales_open_at <= NOW()) AS opened,
              (COALESCE(te.sales_close_at, e.date) >= NOW()) AS not_closed
       FROM ticket_events te JOIN events e ON e.id = te.event_id WHERE te.id = ?`, [ticketEventId]);
    if (!te || !te.published) throw new TicketError(404, 'Event not found');
    if (!te.opened) throw new TicketError(409, 'Sales have not opened yet');
    if (!te.not_closed) throw new TicketError(409, 'Sales are closed');

    const wanted = cleanItems(items, te.max_per_order);
    const ids = [...wanted.keys()].sort((a, b) => a - b);
    // Locking the type rows (always in id order) serialises concurrent buyers of the same type.
    const [types] = await conn.query(
      'SELECT * FROM ticket_types WHERE ticket_event_id = ? AND active = 1 AND id IN (?) ORDER BY id FOR UPDATE', [te.id, ids]);
    if (types.length !== ids.length) throw new TicketError(400, 'Unknown ticket type');

    let total = 0;
    for (const t of types) {
      const qty = wanted.get(t.id);
      if (t.capacity != null) {
        const sold = Number((await conn.query(SOLD_SQL, [t.id]))[0][0].n);
        if (sold + qty > t.capacity) throw new TicketError(409, `Not enough "${t.name}" tickets left`);
      }
      total += t.price_cents * qty;
    }

    let orderId;
    try {
      const [r] = await conn.query(
        `INSERT INTO ticket_orders (public_token, ticket_event_id, user_id, email, name, phone, locale, total_cents, client_key, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NOW() + INTERVAL ? MINUTE)`,
        [newToken(), te.id, userId || null, email, name, phone, locale, total, clientKey, HOLD_MINUTES]);
      orderId = r.insertId;
    } catch (e) {
      if (e.code === 'ER_DUP_ENTRY' && clientKey) { await conn.rollback(); const again = await findByKey(conn); if (again) return again; }
      throw e;
    }
    for (const t of types) {
      await conn.query('INSERT INTO ticket_order_items (order_id, ticket_type_id, qty, unit_price_cents) VALUES (?,?,?,?)',
        [orderId, t.id, wanted.get(t.id), t.price_cents]);
    }
    await conn.commit();
    return (await conn.query('SELECT * FROM ticket_orders WHERE id = ?', [orderId]))[0][0];
  } catch (e) {
    try { await conn.rollback(); } catch { /* already rolled back */ }
    throw e;
  } finally {
    conn.release();
  }
}

// pending/expired -> paid exactly once. An order whose hold ran out but still got paid is honoured:
// the money is already taken, so refusing would just mean a manual refund.
// ponytail: that can oversell a type by the seats of late payers; the admin list shows it, refund by hand.
// Returns true only for the call that made the change, so webhook retries don't re-send the email.
async function markPaid(pool, orderId, txnId) {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [r] = await conn.query(
      `UPDATE ticket_orders SET status = 'paid', paid_at = NOW(), provider_txn_id = COALESCE(?, provider_txn_id)
       WHERE id = ? AND status IN ('pending', 'expired')`, [txnId || null, orderId]);
    if (!r.affectedRows) { await conn.rollback(); return false; }
    const [items] = await conn.query('SELECT ticket_type_id, qty FROM ticket_order_items WHERE order_id = ?', [orderId]);
    for (const it of items) {
      for (let n = 0; n < it.qty; n++) {
        for (let attempt = 0; ; attempt++) {
          try {
            await conn.query('INSERT INTO tickets (order_id, ticket_type_id, code) VALUES (?,?,?)', [orderId, it.ticket_type_id, newCode()]);
            break;
          } catch (e) {
            if (e.code !== 'ER_DUP_ENTRY' || attempt > 4) throw e;
          }
        }
      }
    }
    await conn.commit();
    return true;
  } catch (e) {
    try { await conn.rollback(); } catch { /* already rolled back */ }
    throw e;
  } finally {
    conn.release();
  }
}

// Never trusts what the browser or the webhook body says: the transaction is read back from the provider.
// -> { paid, first } ; first = this call is the one that marked it paid
async function confirmWithProvider(pool, order, txnId, provider) {
  if (order.status === 'paid') return { paid: true, first: false };
  if (!order.provider_order_code || !txnId) return { paid: false, first: false };
  const t = await provider.getTransaction(txnId);
  const good = String(t?.statusId) === 'F'
    && String(t.orderCode) === String(order.provider_order_code)
    && Math.round(Number(t.amount) * 100) === Number(order.total_cents);
  if (!good) return { paid: false, first: false };
  return { paid: true, first: await markPaid(pool, order.id, txnId) };
}

const pad = (n) => String(n).padStart(2, '0');
// Europe/Athens wall clock as YYYYMMDDTHHMMSS, which is what Google wants together with ctz
function athensStamp(date) {
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Europe/Athens', year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
  }).formatToParts(new Date(date)).map((x) => [x.type, x.value]));
  return `${p.year}${p.month}${p.day}T${p.hour}${p.minute}${pad(p.second)}`;
}

function googleCalendarUrl({ title, start, end, location, details }) {
  const s = new Date(start);
  const e = end ? new Date(end) : new Date(s.getTime() + 4 * 3600 * 1000); // ponytail: 4 h when no end time is set
  const q = new URLSearchParams({
    action: 'TEMPLATE', text: title, dates: `${athensStamp(s)}/${athensStamp(e)}`, ctz: 'Europe/Athens',
  });
  if (location) q.set('location', location);
  if (details) q.set('details', details);
  return `https://calendar.google.com/calendar/render?${q}`;
}

module.exports = { HOLD_MINUTES, TicketError, createOrder, markPaid, confirmWithProvider, soldByType, googleCalendarUrl, newToken };
