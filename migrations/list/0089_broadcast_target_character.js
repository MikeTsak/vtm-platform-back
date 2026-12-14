// back/migrations/list/0089_broadcast_target_character.js
// Migration 0089: live_session_broadcasts.target_character_id (a broadcast
// aimed at one character, routes/liveSessions.js). The baseline declares it,
// but on a database where the legacy migrations/run-migrations.js had already
// created the table without it, the baseline's CREATE TABLE IF NOT EXISTS
// skipped it, so every targeted broadcast failed with "Unknown column".
module.exports = {
  name: '0089_broadcast_target_character',
  async up(pool) {
    const [cols] = await pool.query(
      `SELECT 1 FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'live_session_broadcasts' AND COLUMN_NAME = 'target_character_id' LIMIT 1`
    );
    if (cols.length) return;
    await pool.query('ALTER TABLE `live_session_broadcasts` ADD COLUMN `target_character_id` INT(11) DEFAULT NULL');
  },
};
