// back/migrations/list/0090_downtime_resolved_collab.js
// Migration 0090: downtimes.resolved_collab, 1 when Mike and Kikos resolved the action together
// (picked in the admin "Resolved By" dropdown; resolved_by then holds Mike, the display name says both).
// downtimes is system-versioned, so the ALTER needs KEEP history (same as 0064).
module.exports = {
  name: '0090_downtime_resolved_collab',
  async up(pool) {
    const conn = await pool.getConnection();
    try {
      await conn.query('SET SESSION system_versioning_alter_history = KEEP');
      const [cols] = await conn.query(
        `SELECT 1 FROM information_schema.COLUMNS
          WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'downtimes' AND COLUMN_NAME = 'resolved_collab' LIMIT 1`
      );
      if (cols.length) return;
      await conn.query('ALTER TABLE `downtimes` ADD COLUMN `resolved_collab` TINYINT(1) NOT NULL DEFAULT 0 AFTER `resolved_by`');
    } finally {
      conn.release();
    }
  },
};
