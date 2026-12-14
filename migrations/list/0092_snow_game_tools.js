// back/migrations/list/0092_snow_game_tools.js
// Migration 0092: the snow game moved from 30-second click rounds to clearing
// the snow pile at the bottom of the screen with a ladder of tools
// (services/snowGame.js TOOLS). One `tool` tier replaces shovel/ghouls/plow, and
// the round bookkeeping is replaced by report/golden timestamps used for the
// server's rate cap. Idempotent: every column is checked before it is touched.
const COLS_TO_DROP = ['shovel', 'ghouls', 'plow', 'rounds', 'round_started_at', 'last_finished_at'];
const COLS_TO_ADD = {
  tool: 'TINYINT UNSIGNED NOT NULL DEFAULT 0',
  last_report_at: 'DATETIME DEFAULT NULL',
  last_golden_at: 'DATETIME DEFAULT NULL',
};

module.exports = {
  name: '0092_snow_game_tools',
  async up(pool) {
    const [rows] = await pool.query(
      `SELECT COLUMN_NAME FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'snow_game'`
    );
    const have = new Set(rows.map((r) => r.COLUMN_NAME));
    for (const [col, def] of Object.entries(COLS_TO_ADD)) {
      if (!have.has(col)) await pool.query(`ALTER TABLE \`snow_game\` ADD COLUMN \`${col}\` ${def}`);
    }
    for (const col of COLS_TO_DROP) {
      if (have.has(col)) await pool.query(`ALTER TABLE \`snow_game\` DROP COLUMN \`${col}\``);
    }
  },
};
