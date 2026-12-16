// back/migrations/list/0104_ticket_archive.js
// Migration 0104: the ticket shop also keeps the nights that came before online sales.
//   ticket_events.partner     credit shown with the night, e.g. "Cerebral Productions" ("in collaboration with ...")
//   ticket_events.attendance  head count typed by an admin for nights without door check-ins; when NULL, the count
//                             comes from checked-in tickets (routes/tickets.js)
module.exports = {
  name: '0104_ticket_archive',
  async up(pool) {
    const [cols] = await pool.query('SHOW COLUMNS FROM ticket_events');
    const has = new Set(cols.map((c) => c.Field));
    if (!has.has('partner')) await pool.query('ALTER TABLE ticket_events ADD COLUMN partner VARCHAR(120) DEFAULT NULL AFTER location_url');
    if (!has.has('attendance')) await pool.query('ALTER TABLE ticket_events ADD COLUMN attendance INT UNSIGNED DEFAULT NULL AFTER partner');
  },
};
