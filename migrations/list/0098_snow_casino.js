// back/migrations/list/0098_snow_casino.js
// Migration 0098: Mike's Casino, tracked in full for stats (user 12-14).
//   snow_casino_bets     one row per settled bet: every game, stake, payout,
//                        net and what happened (reels, numbers, cards) as JSON.
//                        Poker writes one row per session at cash-out.
//   snow_poker_tables    the live Hold'em tables: one JSON state row each,
//                        locked per request so every server process agrees.
//   snow_poker_sessions  a player's stay at a table: buy-in, cash-out, hands,
//                        when they sat and left and why.
//   snow_poker_hands     every hand dealt: players, cards, board, each action,
//                        pot and winners, start and end.
module.exports = {
  name: '0098_snow_casino',
  async up(pool) {
    await pool.query(`CREATE TABLE IF NOT EXISTS snow_casino_bets (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      season VARCHAR(8) NOT NULL,
      character_id INT NOT NULL,
      game VARCHAR(16) NOT NULL,
      stake DOUBLE NOT NULL,
      payout DOUBLE NOT NULL,
      net DOUBLE NOT NULL,
      detail TEXT DEFAULT NULL,
      at_utc DATETIME(3) NOT NULL,
      KEY snow_casino_bets_char (season, character_id, at_utc),
      KEY snow_casino_bets_game (season, game, at_utc)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
    await pool.query(`CREATE TABLE IF NOT EXISTS snow_poker_tables (
      id INT NOT NULL PRIMARY KEY,
      state MEDIUMTEXT NOT NULL,
      updated_at DATETIME(3) NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
    await pool.query(`CREATE TABLE IF NOT EXISTS snow_poker_sessions (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      season VARCHAR(8) NOT NULL,
      table_id INT NOT NULL,
      character_id INT NOT NULL,
      buy_in DOUBLE NOT NULL,
      cash_out DOUBLE DEFAULT NULL,
      hands INT UNSIGNED NOT NULL DEFAULT 0,
      reason VARCHAR(16) DEFAULT NULL,
      sat_at DATETIME(3) NOT NULL,
      left_at DATETIME(3) DEFAULT NULL,
      KEY snow_poker_sessions_char (season, character_id, sat_at),
      KEY snow_poker_sessions_table (table_id, sat_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
    await pool.query(`CREATE TABLE IF NOT EXISTS snow_poker_hands (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      season VARCHAR(8) NOT NULL,
      table_id INT NOT NULL,
      hand_no INT UNSIGNED NOT NULL,
      pot DOUBLE NOT NULL,
      players TEXT NOT NULL,
      board VARCHAR(64) NOT NULL,
      winners TEXT NOT NULL,
      actions MEDIUMTEXT NOT NULL,
      started_at DATETIME(3) NOT NULL,
      ended_at DATETIME(3) NOT NULL,
      KEY snow_poker_hands_table (season, table_id, ended_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
  },
};
