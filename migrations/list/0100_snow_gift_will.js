// back/migrations/list/0100_snow_gift_will.js
// Migration 0100: a Diablerie can leave the snow you are giving up to an heir (user 12-15, the "διαθήκη").
//   snow_gifts.will  1 = this row is a will, not a gift: the receiver is told "left you ... in their will".
// Written by routes/snow.js POST /api/snow/diablerie { heir }, read by GET /api/snow/me.
module.exports = {
  name: '0100_snow_gift_will',
  async up(pool) {
    const [cols] = await pool.query(
      `SELECT COLUMN_NAME FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'snow_gifts' AND COLUMN_NAME = 'will'`
    );
    if (!cols.length) await pool.query('ALTER TABLE snow_gifts ADD COLUMN will TINYINT(1) NOT NULL DEFAULT 0');
  },
};
