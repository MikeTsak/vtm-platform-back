// services/ticketMail.js
//
// The "your order is confirmed" email for paid ticket orders: SMTP via nodemailer.
//   SMTP_HOST, SMTP_PORT (465 default), SMTP_SECURE ("false" for STARTTLS), SMTP_USER, SMTP_PASS, MAIL_FROM
//   TICKETS_BASE_URL  public address of the shop (default https://tickets.attlarp.gr)
// This is an order confirmation, NOT a fiscal receipt: the legal receipt is issued from the
// Epsilon Smart register and its number, once the admin records it on the order, is echoed here.
// Look: the shop's own colours. Amber is the real world (where, when, how much), red is the fiction.
const nodemailer = require('nodemailer');
const QRCode = require('qrcode');
const { log } = require('../logger');
const { googleCalendarUrl, plainTitle, icsEvent } = require('./tickets');

const baseUrl = () => (process.env.TICKETS_BASE_URL || 'https://tickets.attlarp.gr').replace(/\/$/, '');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const euro = (cents) => `${(cents / 100).toFixed(2).replace('.', ',')} €`;

const C = { night: '#0e0809', panel: '#1a1012', line: '#35201f', amber: '#e2a54a', rose: '#d1243a', text: '#ece5d8', dim: '#a08f8c' };

let transport = null;
const smtpReady = () => !!(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS);
function getTransport() {
  if (!transport) {
    const port = Number(process.env.SMTP_PORT) || 465;
    transport = nodemailer.createTransport({
      host: process.env.SMTP_HOST, port,
      secure: process.env.SMTP_SECURE ? process.env.SMTP_SECURE !== 'false' : port === 465,
      auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
    });
  }
  return transport;
}

const T = {
  el: {
    subject: (t) => `Τα εισιτήριά σου: ${t}`,
    hello: (n) => `${n}, η θέση σου είναι κλεισμένη.`,
    when: 'Πότε', where: 'Πού', map: 'Χάρτης', order: 'Παραγγελία', total: 'Πληρώθηκε', receipt: 'Αριθμός απόδειξης',
    show: 'Ένας κωδικός ανά άτομο. Δείξε τον στην είσοδο, από το κινητό ή τυπωμένο.',
    cal: 'Στο Google Calendar', page: 'Η παραγγελία μου',
    note: 'Επιβεβαίωση παραγγελίας, όχι φορολογικό παραστατικό. Η απόδειξη εκδίδεται χωριστά.',
    test: 'ΔΟΚΙΜΑΣΤΙΚΟ EMAIL: οι κωδικοί δεν ισχύουν.',
  },
  en: {
    subject: (t) => `Your tickets: ${t}`,
    hello: (n) => `${n}, your place is booked.`,
    when: 'When', where: 'Where', map: 'Map', order: 'Order', total: 'Paid', receipt: 'Receipt number',
    show: 'One code per person. Show it at the door, on your phone or printed.',
    cal: 'Add to Google Calendar', page: 'My order',
    note: 'Order confirmation, not a tax document. The receipt is issued separately.',
    test: 'TEST EMAIL: these codes are not valid.',
  },
};

const fmtDate = (d, locale) => new Intl.DateTimeFormat(locale === 'en' ? 'en-GB' : 'el-GR', {
  timeZone: 'Europe/Athens', weekday: 'long', day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit',
}).format(new Date(d));

// everything the email and the order page need, in one read
async function loadOrder(pool, orderId) {
  const [[o]] = await pool.query(
    `SELECT o.*, e.title, e.date AS starts_at, e.description, te.location, te.location_url, te.ends_at
     FROM ticket_orders o JOIN ticket_events te ON te.id = o.ticket_event_id JOIN events e ON e.id = te.event_id WHERE o.id = ?`, [orderId]);
  if (!o) return null;
  o.title = plainTitle(o.title);
  const [tickets] = await pool.query(
    'SELECT t.id, t.code, t.checked_in_at, tt.name AS type_name FROM tickets t JOIN ticket_types tt ON tt.id = t.ticket_type_id WHERE t.order_id = ? ORDER BY t.id', [orderId]);
  o.tickets = tickets;
  o.calendar_url = googleCalendarUrl({
    title: o.title, start: o.starts_at, end: o.ends_at, location: o.location, details: `${baseUrl()}/order/${o.public_token}`,
  });
  return o;
}

async function buildMessage(o, { test = false } = {}) {
  const t = T[o.locale] || T.el;
  const link = `${baseUrl()}/order/${o.public_token}`;
  const attachments = [];
  const seats = [];
  for (const k of o.tickets) {
    const cid = `qr-${k.code}@att`;
    attachments.push({ filename: `${k.code}.png`, content: await QRCode.toBuffer(k.code, { margin: 1, width: 260 }), cid });
    seats.push(`<td style="padding:0 12px 16px 0;vertical-align:top">
      <img src="cid:${cid}" width="130" height="130" alt="QR ${esc(k.code)}" style="display:block;background:#fff;padding:6px;border-radius:4px">
      <div style="margin-top:6px;color:${C.text};font:12px/1.4 monospace;letter-spacing:2px">${esc(k.code)}</div>
      <div style="color:${C.dim};font:12px/1.4 Arial,sans-serif">${esc(k.type_name)}</div></td>`);
  }
  // the night as a calendar file: opens straight into Apple Calendar / Outlook (Google has its own link below)
  attachments.push({
    filename: 'athens-through-time.ics', contentType: 'text/calendar; charset=utf-8; method=PUBLISH',
    content: icsEvent({ uid: `order-${o.id}-${o.public_token}`, title: o.title, start: o.starts_at, end: o.ends_at, location: o.location, url: link }),
  });
  const fact = (label, value, extra = '') => `<tr><td style="padding:3px 14px 3px 0;color:${C.amber};font:11px/1.6 Arial,sans-serif;letter-spacing:2px;text-transform:uppercase;white-space:nowrap">${esc(label)}</td><td style="padding:3px 0;color:${C.text};font:15px/1.5 Arial,sans-serif">${esc(value)}${extra}</td></tr>`;
  const mapLink = o.location_url ? ` &nbsp;<a href="${esc(o.location_url)}" style="color:${C.amber}">${esc(t.map)}</a>` : '';
  const rows = [
    fact(t.when, fmtDate(o.starts_at, o.locale)),
    o.location && fact(t.where, o.location, mapLink),
    fact(t.order, `#${o.id}`),
    fact(t.total, euro(o.total_cents)),
    o.receipt_ref && fact(t.receipt, o.receipt_ref),
  ].filter(Boolean).join('');
  const btn = (href, label, bg, fg) => `<a href="${esc(href)}" style="display:inline-block;margin:0 8px 8px 0;padding:11px 18px;background:${bg};color:${fg};text-decoration:none;border-radius:3px;font:bold 13px Arial,sans-serif">${esc(label)}</a>`;
  const banner = test ? `<tr><td style="padding:10px 28px;background:${C.rose};color:#fff;font:bold 12px Arial,sans-serif;letter-spacing:1px">${esc(t.test)}</td></tr>` : '';

  const html = `<!doctype html><html><body style="margin:0;background:${C.night}">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:${C.night}"><tr><td align="center" style="padding:28px 12px">
  <table width="560" cellpadding="0" cellspacing="0" style="max-width:560px;background:${C.panel};border:1px solid ${C.line}">
    ${banner}
    <tr><td style="padding:26px 28px 0;color:${C.rose};font:12px Arial,sans-serif;letter-spacing:3px;text-transform:uppercase">Athens Through Time</td></tr>
    <tr><td style="padding:6px 28px 4px;color:#fff;font:bold 26px/1.2 Georgia,serif">${esc(o.title)}</td></tr>
    <tr><td style="padding:6px 28px 18px;color:${C.text};font:15px/1.5 Arial,sans-serif">${esc(t.hello(o.name))}</td></tr>
    <tr><td style="padding:0 28px 18px"><table cellpadding="0" cellspacing="0">${rows}</table></td></tr>
    <tr><td style="padding:18px 28px 0;border-top:1px solid ${C.line}"><table cellpadding="0" cellspacing="0"><tr>${seats.join('')}</tr></table>
      <p style="margin:0 0 18px;color:${C.dim};font:13px/1.5 Arial,sans-serif">${esc(t.show)}</p></td></tr>
    <tr><td style="padding:0 28px 22px">${btn(o.calendar_url, t.cal, C.amber, C.night)}${btn(link, t.page, C.line, C.text)}</td></tr>
    <tr><td style="padding:14px 28px 22px;color:${C.dim};font:11px/1.5 Arial,sans-serif;border-top:1px solid ${C.line}">${esc(t.note)}</td></tr>
  </table></td></tr></table></body></html>`;

  const text = [test ? t.test : null, t.hello(o.name), '', `${t.when}: ${fmtDate(o.starts_at, o.locale)}`,
    o.location ? `${t.where}: ${o.location}${o.location_url ? ` (${o.location_url})` : ''}` : null,
    `${t.order}: #${o.id}`, `${t.total}: ${euro(o.total_cents)}`, o.receipt_ref ? `${t.receipt}: ${o.receipt_ref}` : null, '',
    ...o.tickets.map((k) => `${k.type_name}: ${k.code}`), '', t.show, '',
    `${t.cal}: ${o.calendar_url}`, `${t.page}: ${link}`, '', t.note].filter((x) => x != null).join('\n');

  return {
    from: process.env.MAIL_FROM || process.env.SMTP_USER, to: o.email,
    subject: (test ? '[TEST] ' : '') + t.subject(o.title), html, text, attachments,
  };
}

// Sends the confirmation of a paid order. Never throws: a mail problem must not undo a payment.
// -> true when the SMTP server accepted it
async function sendOrderEmail(pool, orderId) {
  try {
    if (!smtpReady()) { log.warn('Ticket email skipped: SMTP not configured', { order_id: orderId }); return false; }
    const o = await loadOrder(pool, orderId);
    if (!o || o.status !== 'paid' || !o.tickets.length) return false;
    await getTransport().sendMail(await buildMessage(o));
    await pool.query('UPDATE ticket_orders SET emailed_at = NOW() WHERE id = ?', [orderId]);
    return true;
  } catch (e) {
    log.err('Ticket email failed', { order_id: orderId, message: e.message });
    return false;
  }
}

// Admin > "send a test email": the real template, the next event on sale, made-up codes, a TEST banner.
// Nothing is written to the database. Throws, so the admin sees the SMTP error itself.
async function sendTestEmail(pool, to, locale = 'el') {
  if (!smtpReady()) throw new Error('SMTP is not configured on the server (SMTP_HOST, SMTP_USER, SMTP_PASS)');
  const [[ev]] = await pool.query(
    `SELECT e.title, e.date AS starts_at, te.location, te.location_url, te.ends_at FROM ticket_events te JOIN events e ON e.id = te.event_id
     ORDER BY (e.date < NOW()), e.date LIMIT 1`);
  const o = {
    id: 0, public_token: 'test', locale: locale === 'en' ? 'en' : 'el', name: 'Test', email: to, total_cents: 2000, receipt_ref: null,
    title: plainTitle(ev?.title || 'Athens Through Time'), starts_at: ev?.starts_at || new Date(), location: ev?.location, location_url: ev?.location_url,
    tickets: [{ code: 'TESTTESTTEST', type_name: 'Test' }],
  };
  o.calendar_url = googleCalendarUrl({ title: o.title, start: o.starts_at, end: ev?.ends_at, location: o.location });
  const info = await getTransport().sendMail(await buildMessage(o, { test: true }));
  return { messageId: info.messageId, accepted: info.accepted };
}

module.exports = { sendOrderEmail, sendTestEmail, loadOrder, buildMessage };
