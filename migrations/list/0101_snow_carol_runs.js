// back/migrations/list/0101_snow_carol_runs.js
// Migration 0101: Κάλαντα tracked in full for stats (user 12-16: "everything tracked").
//   snow_carol_runs  one row per song started: who, at which door (host key and
//                    the name it had then), which song, speed, grade, notes hit
//                    of the song's tiles, encore notes, score, perfect, the snow
//                    paid and how (first full treat / repeat), a new καραβάκι
//                    light, when it started and ended. A song never finished
//                    (tab closed, another door knocked) keeps grade and ended_at NULL.
// Written by routes/snow.js POST /api/snow/carols inside withRow; read by services/snowStats.js.
// The repeat flag is `again`: REPEAT is a reserved word in MariaDB/MySQL.
module.exports = {
  name: '0101_snow_carol_runs',
  async up(pool) {
    await pool.query(`CREATE TABLE IF NOT EXISTS snow_carol_runs (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      season VARCHAR(8) NOT NULL,
      character_id INT NOT NULL,
      host VARCHAR(32) NOT NULL,
      host_name VARCHAR(191) DEFAULT NULL,
      song VARCHAR(40) NOT NULL,
      speed TINYINT UNSIGNED NOT NULL,
      grade CHAR(1) DEFAULT NULL,
      hits INT UNSIGNED NOT NULL DEFAULT 0,
      tiles INT UNSIGNED NOT NULL DEFAULT 0,
      encore INT UNSIGNED NOT NULL DEFAULT 0,
      score INT UNSIGNED NOT NULL DEFAULT 0,
      perfect TINYINT(1) NOT NULL DEFAULT 0,
      reward DOUBLE NOT NULL DEFAULT 0,
      first_treat TINYINT(1) NOT NULL DEFAULT 0,
      again TINYINT(1) NOT NULL DEFAULT 0,
      orn_new TINYINT(1) NOT NULL DEFAULT 0,
      expired TINYINT(1) NOT NULL DEFAULT 0,
      started_at DATETIME(3) NOT NULL,
      ended_at DATETIME(3) DEFAULT NULL,
      KEY snow_carol_runs_char (season, character_id, started_at),
      KEY snow_carol_runs_host (season, host, started_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
  },
};
