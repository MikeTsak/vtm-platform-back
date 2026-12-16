// back/migrations/list/0103_snow_gift_note.js
// Migration 0103: an optional comment sent with a snow gift (user 12-16).
//   snow_gifts.note  up to 200 chars, shown to the receiver with the gift (also on a secret-admirer gift).
// Written by routes/snow.js POST /api/snow/gift { note }, read by GET /api/snow/me.
module.exports = {
  name: '0103_snow_gift_note',
  async up(pool) {
    const [cols] = await pool.query(
      `SELECT COLUMN_NAME FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'snow_gifts' AND COLUMN_NAME = 'note'`
    );
    if (!cols.length) await pool.query('ALTER TABLE snow_gifts ADD COLUMN note VARCHAR(200) DEFAULT NULL');
  },
};
