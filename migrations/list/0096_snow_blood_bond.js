// back/migrations/list/0096_snow_blood_bond.js
// Migration 0096: the Blood Bond shop (services/snowGame.js PERKS). Every
// Diablerie level gained is a point of `blood` to spend on permanent perks.
// Players who already committed Diablerie get their levels as blood, once,
// when the column is first added.
module.exports = {
  name: '0096_snow_blood_bond',
  async up(pool) {
    const [rows] = await pool.query(
      `SELECT COLUMN_NAME FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'snow_game'`
    );
    const have = new Set(rows.map((r) => r.COLUMN_NAME));
    if (!have.has('blood')) {
      await pool.query('ALTER TABLE `snow_game` ADD COLUMN `blood` DOUBLE NOT NULL DEFAULT 0');
      await pool.query('UPDATE `snow_game` SET `blood` = `prestige` WHERE `prestige` > 0');
    }
    if (!have.has('perks')) await pool.query('ALTER TABLE `snow_game` ADD COLUMN `perks` TEXT DEFAULT NULL');
  },
};
