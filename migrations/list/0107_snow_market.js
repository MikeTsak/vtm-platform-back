// back/migrations/list/0107_snow_market.js
// Migration 0107: Το Χρηματιστήριο του Αγίου Κάιν, the snow game's Christmas stock market (user 12-21).
//   snow_market         one row per season: the whole market as JSON (stocks, prices and their
//                       history, everyone's holdings and follow accounts, news, feed), locked
//                       per request by routes/snow.js like the roulette table.
//   snow_market_trades  everything that happened in it, for stats ("everything tracked"): every
//                       buy, sell, company founded, Touchstone gift, follow / unfollow (and each
//                       follow account's rebalance), dividend claimed, delisting and the Christmas
//                       cash-out. snow = snow moved, net = what it moved the board total by.
// Written by routes/snow.js; read by services/snowStats.js.
module.exports = {
  name: '0107_snow_market',
  async up(pool) {
    await pool.query(`CREATE TABLE IF NOT EXISTS snow_market (
      season VARCHAR(8) NOT NULL PRIMARY KEY,
      state MEDIUMTEXT NOT NULL,
      updated_at DATETIME(3) NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
    await pool.query(`CREATE TABLE IF NOT EXISTS snow_market_trades (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      season VARCHAR(8) NOT NULL,
      character_id INT NOT NULL,
      kind VARCHAR(12) NOT NULL,
      ticker VARCHAR(8) DEFAULT NULL,
      qty DOUBLE DEFAULT NULL,
      price DOUBLE DEFAULT NULL,
      snow DOUBLE NOT NULL DEFAULT 0,
      net DOUBLE NOT NULL DEFAULT 0,
      detail TEXT DEFAULT NULL,
      at_utc DATETIME(3) NOT NULL,
      KEY snow_market_trades_char (season, character_id, at_utc),
      KEY snow_market_trades_kind (season, kind, at_utc)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
  },
};
