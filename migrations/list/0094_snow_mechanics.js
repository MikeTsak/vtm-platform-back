// back/migrations/list/0094_snow_mechanics.js
// Migration 0094: more snow game mechanics (services/snowGame.js): helper
// upgrades, achievements, Diablerie (prestige), the Hunger meter and the Beast,
// Masquerade breaches that stop helpers, plus a stats blob (golden catches,
// gambles, advent presents, gifts...). Idempotent: every column is checked.
module.exports = {
  name: '0094_snow_mechanics',
  async up(pool) {
    const [rows] = await pool.query(
      `SELECT COLUMN_NAME FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'snow_game'`
    );
    const have = new Set(rows.map((r) => r.COLUMN_NAME));
    const add = {
      upgrades: 'TEXT DEFAULT NULL',               // JSON ["ghoul:0", ...]
      achievements: 'TEXT DEFAULT NULL',           // JSON ["snow_1k", ...]
      stats: 'TEXT DEFAULT NULL',                  // JSON counters
      prestige: 'INT NOT NULL DEFAULT 0',          // Diablerie levels
      hunger: 'DOUBLE NOT NULL DEFAULT 0',
      hunger_ms: 'BIGINT DEFAULT NULL',
      beast_until_ms: 'BIGINT DEFAULT NULL',
      halt_until_ms: 'BIGINT DEFAULT NULL',        // helpers stopped until (Beast, breach)
    };
    for (const [col, def] of Object.entries(add)) {
      if (!have.has(col)) await pool.query(`ALTER TABLE \`snow_game\` ADD COLUMN \`${col}\` ${def}`);
    }
  },
};
