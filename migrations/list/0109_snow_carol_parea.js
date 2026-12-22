// back/migrations/list/0109_snow_carol_parea.js
// Migration 0109: Κάλαντα redesigned as a παρέα (user 12-22): up to four carollers
// sing one song at a door, each a part, each whenever they like; the host answers.
//   snow_carol_groups  one row per performance at a door: who leads, which song,
//                      solo or παρέα, when it was sent to the host (NULL while it
//                      waits for voices; routes/snow.js also treats a παρέα as sent
//                      OPEN_MS after it opened), the host's answer (open / encore /
//                      shut), which line, by whom (host / auto), how well it sang.
//   snow_carol_parts   one row per part taken: the caroller, the run, speed and seed
//                      (the chart is rebuilt from them), when it was played, grade,
//                      notes hit, the hit mask (one character per tile), the snow the
//                      song paid, and the door's treat (production-seconds set by the
//                      answer, `treat` = the snow paid when the caroller collected it).
//                      UNIQUE (group_id, part): two carollers can't take one part.
//   snow_carol_runs    + part, group_id, practice (practice runs are kept, never paid,
//                      left out of boards and stats).
// High churn, short-lived: not system versioned.
async function addColumn(pool, table, column, ddl) {
  const [cols] = await pool.query(
    'SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ? LIMIT 1', [table, column]);
  if (!cols.length) await pool.query(`ALTER TABLE \`${table}\` ADD COLUMN ${ddl}`);
}

module.exports = {
  name: '0109_snow_carol_parea',
  async up(pool) {
    await pool.query(`CREATE TABLE IF NOT EXISTS snow_carol_groups (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      season VARCHAR(8) NOT NULL,
      night CHAR(10) NOT NULL,
      host VARCHAR(32) NOT NULL,
      host_name VARCHAR(191) DEFAULT NULL,
      song VARCHAR(40) NOT NULL,
      speed TINYINT UNSIGNED NOT NULL DEFAULT 0,
      leader INT NOT NULL,
      solo TINYINT(1) NOT NULL DEFAULT 0,
      created_at DATETIME(3) NOT NULL,
      delivered_at DATETIME(3) DEFAULT NULL,
      answer VARCHAR(8) DEFAULT NULL,
      line TINYINT UNSIGNED DEFAULT NULL,
      answered_by VARCHAR(8) DEFAULT NULL,
      answered_at DATETIME(3) DEFAULT NULL,
      acc DOUBLE DEFAULT NULL,
      members TINYINT UNSIGNED NOT NULL DEFAULT 0,
      KEY snow_carol_groups_night (season, night, host),
      KEY snow_carol_groups_host (season, host, created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
    await pool.query(`CREATE TABLE IF NOT EXISTS snow_carol_parts (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      group_id BIGINT UNSIGNED NOT NULL,
      part VARCHAR(10) NOT NULL,
      character_id INT NOT NULL,
      run_id CHAR(12) NOT NULL,
      speed TINYINT UNSIGNED NOT NULL DEFAULT 0,
      seed INT UNSIGNED NOT NULL DEFAULT 0,
      reserved_at DATETIME(3) NOT NULL,
      done_at DATETIME(3) DEFAULT NULL,
      grade CHAR(1) DEFAULT NULL,
      hits INT UNSIGNED NOT NULL DEFAULT 0,
      tiles INT UNSIGNED NOT NULL DEFAULT 0,
      encore INT UNSIGNED NOT NULL DEFAULT 0,
      score INT UNSIGNED NOT NULL DEFAULT 0,
      mask TEXT DEFAULT NULL,
      reward DOUBLE NOT NULL DEFAULT 0,
      treat_s DOUBLE DEFAULT NULL,
      treat DOUBLE NOT NULL DEFAULT 0,
      claimed TINYINT(1) NOT NULL DEFAULT 0,
      UNIQUE KEY snow_carol_parts_slot (group_id, part),
      KEY snow_carol_parts_char (character_id, claimed)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
    await addColumn(pool, 'snow_carol_runs', 'part', "`part` VARCHAR(10) NOT NULL DEFAULT 'melody'");
    await addColumn(pool, 'snow_carol_runs', 'group_id', '`group_id` BIGINT UNSIGNED DEFAULT NULL');
    await addColumn(pool, 'snow_carol_runs', 'practice', '`practice` TINYINT(1) NOT NULL DEFAULT 0');
  },
};
