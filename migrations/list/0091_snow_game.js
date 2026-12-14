// back/migrations/list/0091_snow_game.js
// Migration 0091: snow_game, the Christmas shovel mini-game (routes/snow.js).
// One row per character per winter season; the season key rolls over on its
// own each March, so last winter's rows stay as history and nobody is reset by hand.
module.exports = {
  name: '0091_snow_game',
  async up(pool) {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS \`snow_game\` (
        \`season\` VARCHAR(8) NOT NULL,
        \`character_id\` INT(11) NOT NULL,
        \`balance\` BIGINT NOT NULL DEFAULT 0,
        \`total\` BIGINT NOT NULL DEFAULT 0,
        \`shovel\` TINYINT UNSIGNED NOT NULL DEFAULT 0,
        \`ghouls\` TINYINT UNSIGNED NOT NULL DEFAULT 0,
        \`plow\` TINYINT(1) NOT NULL DEFAULT 0,
        \`rounds\` INT NOT NULL DEFAULT 0,
        \`round_started_at\` DATETIME DEFAULT NULL,
        \`last_finished_at\` DATETIME DEFAULT NULL,
        PRIMARY KEY (\`season\`, \`character_id\`),
        KEY \`idx_snow_board\` (\`season\`, \`total\`)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    `);
  },
};
