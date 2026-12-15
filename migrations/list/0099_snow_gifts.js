// back/migrations/list/0099_snow_gifts.js
// Migration 0099: who sent a snow gift, so the receiver is told (user 12-15).
//   snow_gifts  one row per gift: sender, receiver, snow sent and landed (after
//               the ΑΑΔΕ cut), `secret` = sent as a secret admirer (the receiver
//               is never told who), `seen` = the receiver has been shown it.
// Written by routes/snow.js POST /api/snow/gift, read and marked seen by GET /api/snow/me.
module.exports = {
  name: '0099_snow_gifts',
  async up(pool) {
    await pool.query(`CREATE TABLE IF NOT EXISTS snow_gifts (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      season VARCHAR(8) NOT NULL,
      from_char INT NOT NULL,
      to_char INT NOT NULL,
      amount DOUBLE NOT NULL,
      landed DOUBLE NOT NULL,
      secret TINYINT(1) NOT NULL DEFAULT 0,
      seen TINYINT(1) NOT NULL DEFAULT 0,
      at_utc DATETIME(3) NOT NULL,
      KEY snow_gifts_to (season, to_char, seen)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
  },
};
