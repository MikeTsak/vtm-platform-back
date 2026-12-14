// back/migrations/list/0097_snow_events.js
// Migration 0097: the snow game's history, for Admin > Snow stats.
//   snow_events   one row per thing a player did (unlock, buy, badge, flake,
//                 breach, Beast, Diablerie, perk, gift, advent), stamped in UTC.
//   snow_activity clicks, seconds played and snow earned per player per UTC
//                 hour (clicks arrive every second, so they are summed, not logged).
// Written by routes/snow.js withRow in the same transaction as the save.
module.exports = {
  name: '0097_snow_events',
  async up(pool) {
    await pool.query(`CREATE TABLE IF NOT EXISTS snow_events (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      season VARCHAR(8) NOT NULL,
      character_id INT NOT NULL,
      kind VARCHAR(16) NOT NULL,
      ref VARCHAR(32) DEFAULT NULL,
      amount DOUBLE DEFAULT NULL,
      at_utc DATETIME(3) NOT NULL,
      KEY snow_events_kind (season, kind, ref, at_utc),
      KEY snow_events_char (season, character_id, at_utc)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
    await pool.query(`CREATE TABLE IF NOT EXISTS snow_activity (
      season VARCHAR(8) NOT NULL,
      character_id INT NOT NULL,
      hour_utc DATETIME NOT NULL,
      clicks INT UNSIGNED NOT NULL DEFAULT 0,
      play_s INT UNSIGNED NOT NULL DEFAULT 0,
      snow DOUBLE NOT NULL DEFAULT 0,
      PRIMARY KEY (season, character_id, hour_utc),
      KEY snow_activity_hour (season, hour_utc)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
  },
};
