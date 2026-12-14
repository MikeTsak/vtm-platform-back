// back/migrations/list/0093_snow_clicker.js
// Migration 0093: the snow game became a Cookie-Clicker-style idle game
// (services/snowGame.js): helpers bought with snow produce it every second,
// also while the player is away (server-computed, capped), clicks are reported
// in batches, golden snowflakes roll timed buffs. balance/total turn DOUBLE
// (production is fractional), and the batch-report column is replaced by
// millisecond clocks for production, clicks and the active buff.
// Idempotent: every column is checked before it is touched.
module.exports = {
  name: '0093_snow_clicker',
  async up(pool) {
    const [rows] = await pool.query(
      `SELECT COLUMN_NAME, DATA_TYPE FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'snow_game'`
    );
    const type = Object.fromEntries(rows.map((r) => [r.COLUMN_NAME, String(r.DATA_TYPE).toLowerCase()]));
    const add = {
      helpers: 'TEXT DEFAULT NULL',          // JSON { helperId: count }
      tick_ms: 'BIGINT DEFAULT NULL',        // production settled up to here
      click_ms: 'BIGINT DEFAULT NULL',       // last accepted click batch
      buff: 'VARCHAR(16) DEFAULT NULL',      // frenzy | rush
      buff_until_ms: 'BIGINT DEFAULT NULL',
    };
    for (const [col, def] of Object.entries(add)) {
      if (!type[col]) await pool.query(`ALTER TABLE \`snow_game\` ADD COLUMN \`${col}\` ${def}`);
    }
    for (const col of ['balance', 'total']) {
      if (type[col] && type[col] !== 'double') await pool.query(`ALTER TABLE \`snow_game\` MODIFY \`${col}\` DOUBLE NOT NULL DEFAULT 0`);
    }
    if (type.last_report_at) await pool.query('ALTER TABLE `snow_game` DROP COLUMN `last_report_at`');
  },
};
