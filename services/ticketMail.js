// services/ticketMail.js
//
// The "your order is confirmed" email for paid ticket orders: SMTP via nodemailer.
//   SMTP_HOST, SMTP_PORT (465 default), SMTP_SECURE ("false" for STARTTLS), SMTP_USER, SMTP_PASS, MAIL_FROM
//   TICKETS_BASE_URL  public address of the shop (default https://tickets.attlarp.gr)
// This is an order confirmation, NOT a fiscal receipt: the legal receipt comes from the cash register,
// and its number, when the admin records one, is only echoed here.
const nodemailer = require('nodemailer');
const QRCode = require('qrcode');
const { log } = require('../logger');
const { googleCalendarUrl } = require('./tickets');

const baseUrl = () => (process.env.TICKETS_BASE_URL || 'https://tickets.attlarp.gr').replace(/\/$/, '');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const euro = (cents) => `${(cents / 100).toFixed(2).replace('.', ',')} €`;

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
    subject: (t) => `Επιβεβαίωση παραγγελίας: ${t}`,
    hello: (n) => `Γεια σου ${n},`,
    thanks: 'Η πληρωμή σου ολοκληρώθηκε και τα εισιτήριά σου είναι έτοιμα.',
    when: 'Πότε', where: 'Πού', order: 'Παραγγελία', total: 'Σύνολο', receipt: 'Αριθμός απόδειξης',
    tickets: 'Τα εισιτήριά σου', show: 'Δείξε τον κωδικό QR στην είσοδο.',
    cal: 'Προσθήκη στο Google Calendar', page: 'Άνοιγμα της παραγγελίας',
    note: 'Αυτό το email είναι επιβεβαίωση παραγγελίας και όχι φορολογικό παραστατικό.',
  },
  en: {
    subject: (t) => `Order confirmation: ${t}`,
    hello: (n) => `Hello ${n},`,
    thanks: 'Your payment went through and your tickets are ready.',
    when: 'When', where: 'Where', order: 'Order', total: 'Total', receipt: 'Receipt number',
    tickets: 'Your tickets', show: 'Show the QR code at the door.',
    cal: 'Add to Google Calendar', page: 'Open your order',
    note: 'This email is an order confirmation, not a tax document.',
  },
};

const fmtDate = (d, locale) => new Intl.DateTimeFormat(locale === 'en' ? 'en-GB' : 'el-GR', {
  timeZone: 'Europe/Athens', dateStyle: 'full', timeStyle: 'short',
}).format(new Date(d));

// everything the email and the order page need, in one read
async function loadOrder(pool, orderId) {
  const [[o]] = await pool.query(
    `SELECT o.*, e.title, e.date AS starts_at, e.description, te.location, te.location_url, te.ends_at
     FROM ticket_orders o JOIN ticket_events te ON te.id = o.ticket_event_id JOIN events e ON e.id = te.event_id WHERE o.id = ?`, [orderId]);
  if (!o) return null;
  const [tickets] = await pool.query(
    'SELECT t.id, t.code, t.checked_in_at, tt.name AS type_name FROM tickets t JOIN ticket_types tt ON tt.id = t.ticket_type_id WHERE t.order_id = ? ORDER BY t.id', [orderId]);
  o.tickets = tickets;
  o.calendar_url = googleCalendarUrl({
    title: o.title, start: o.starts_at, end: o.ends_at, location: o.location, details: `${baseUrl()}/order/${o.public_token}`,
  });
  return o;
}

async function buildMessage(o) {
  const t = T[o.locale] || T.el;
  const link = `${baseUrl()}/order/${o.public_token}`;
  const attachments = [];
  const seats = [];
  for (const k of o.tickets) {
    const cid = `qr-${k.code}@att`;
    attachments.push({ filename: `${k.code}.png`, content: await QRCode.toBuffer(k.code, { margin: 1, width: 240 }), cid });
    seats.push(`<tr><td style="padding:12px 0;border-top:1px solid #2a2a2a"><img src="cid:${cid}" width="120" height="120" alt="QR ${esc(k.code)}" style="display:block;background:#fff;padding:6px"></td>
      <td style="padding:12px 16px;border-top:1px solid #2a2a2a;color:#e8e2d6"><b>${esc(k.type_name)}</b><br><span style="font-family:monospace;letter-spacing:2px">${esc(k.code)}</span></td></tr>`);
  }
  const rows = [[t.when, fmtDate(o.starts_at, o.locale)], o.location && [t.where, o.location], [t.order, `#${o.id}`], [t.total, euro(o.total_cents)], o.receipt_ref && [t.receipt, o.receipt_ref]]
    .filter(Boolean).map(([a, b]) => `<tr><td style="padding:4px 12px 4px 0;color:#9a9486">${esc(a)}</td><td style="padding:4px 0;color:#e8e2d6">${esc(b)}</td></tr>`).join('');
  const btn = (href, label) => `<a href="${esc(href)}" style="display:inline-block;margin:6px 8px 6px 0;padding:11px 18px;background:#8a1c1c;color:#fff;text-decoration:none;border-radius:4px">${esc(label)}</a>`;

  const html = `<!doctype html><html><body style="margin:0;background:#0b0b0d;font-family:Georgia,'Times New Roman',serif">
  <table width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:24px 12px">
  <table width="560" cellpadding="0" cellspacing="0" style="max-width:560px;background:#151518;border:1px solid #2a2a2a;border-radius:6px">
    <tr><td style="padding:28px 28px 8px;color:#c9a24a;font-size:13px;letter-spacing:3px;text-transform:uppercase">Athens Through Time</td></tr>
    <tr><td style="padding:0 28px 8px;color:#fff;font-size:24px">${esc(o.title)}</td></tr>
    <tr><td style="padding:8px 28px;color:#e8e2d6;line-height:1.5">${esc(t.hello(o.name))}<br>${esc(t.thanks)}</td></tr>
    <tr><td style="padding:8px 28px"><table cellpadding="0" cellspacing="0">${rows}</table></td></tr>
    <tr><td style="padding:16px 28px 0;color:#c9a24a">${esc(t.tickets)}</td></tr>
    <tr><td style="padding:0 28px"><table cellpadding="0" cellspacing="0">${seats.join('')}</table><p style="color:#9a9486;font-size:13px">${esc(t.show)}</p></td></tr>
    <tr><td style="padding:8px 28px 20px">${btn(o.calendar_url, t.cal)}${btn(link, t.page)}</td></tr>
    <tr><td style="padding:16px 28px 24px;color:#6f6a5e;font-size:12px;border-top:1px solid #2a2a2a">${esc(t.note)}</td></tr>
  </table></td></tr></table></body></html>`;

  const text = [t.hello(o.name), t.thanks, '', `${t.when}: ${fmtDate(o.starts_at, o.locale)}`, o.location && `${t.where}: ${o.location}`,
    `${t.order}: #${o.id}`, `${t.total}: ${euro(o.total_cents)}`, '', ...o.tickets.map((k) => `${k.type_name}: ${k.code}`), '',
    `${t.cal}: ${o.calendar_url}`, `${t.page}: ${link}`, '', t.note].filter((x) => x !== false && x != null).join('\n');

  return {
    from: process.env.MAIL_FROM || process.env.SMTP_USER, to: o.email,
    subject: t.subject(o.title), html, text, attachments,
  };
}

// Sends the confirmation once; emailed_at is set only after the SMTP server accepted it, so a failure can be retried.
// -> true when sent, false when skipped or failed (never throws: a mail problem must not undo a payment)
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

module.exports = { sendOrderEmail, loadOrder, buildMessage };
