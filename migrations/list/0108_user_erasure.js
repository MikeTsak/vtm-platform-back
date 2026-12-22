// back/migrations/list/0108_user_erasure.js
// Migration 0108: erasing a player on request (GDPR), services/userErasure.js.
//   users.erased_at   set on the erased account and on its older characters' archive
//                     accounts. Chat stops joining such an account to its
//                     character, so players see the placeholder name there; the
//                     court hierarchy reads characters directly and keeps it.
//   erased_content    the original text/media of every row the erasure blanked
//                     to "[meta: removed after request from user]". Only admins read
//                     it (GET /api/admin/users/:id/erased-content).
//
// users: ALTER with KEEP in case the host versions it (as 0075).
module.exports = {
  name: '0108_user_erasure',
  async up(pool) {
    const [cols] = await pool.query(
      `SELECT 1 FROM information_schema.COLUMNS
       WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'users' AND COLUMN_NAME = 'erased_at' LIMIT 1`
    );
    if (!cols.length) {
      const conn = await pool.getConnection();
      try {
        await conn.query('SET SESSION system_versioning_alter_history = KEEP');
        await conn.query('ALTER TABLE `users` ADD COLUMN `erased_at` DATETIME NULL DEFAULT NULL');
      } finally {
        conn.release();
      }
    }
    await pool.query(`CREATE TABLE IF NOT EXISTS erased_content (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      user_id INT UNSIGNED NOT NULL,
      source_table VARCHAR(64) NOT NULL,
      source_id BIGINT UNSIGNED NOT NULL,
      source_column VARCHAR(64) NOT NULL,
      original LONGBLOB NULL,
      erased_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      KEY idx_erased_user (user_id),
      KEY idx_erased_source (source_table, source_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
  },
};
