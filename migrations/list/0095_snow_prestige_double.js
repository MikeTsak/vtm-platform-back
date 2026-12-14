// back/migrations/list/0095_snow_prestige_double.js
// Migration 0095: snow_game.prestige INT -> DOUBLE. Prestige is
// floor(sqrt(total / 1e7)), so an INT overflows (and the save is refused)
// once a lifetime total passes ~4.6e25; balance/total are already DOUBLE.
module.exports = {
  name: '0095_snow_prestige_double',
  async up(pool) {
    const [[col]] = await pool.query(
      `SELECT DATA_TYPE FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'snow_game' AND COLUMN_NAME = 'prestige'`
    );
    if (col && col.DATA_TYPE !== 'double') {
      await pool.query('ALTER TABLE `snow_game` MODIFY `prestige` DOUBLE NOT NULL DEFAULT 0');
    }
  },
};
