// back/migrations/list/0106_snow_identity.js
// Migration 0106: which character a player plays in the snow game (user 12-17).
//   snow_identity   one row per player: the character whose snow save they play. After a death the new
//                   character keeps playing the old save under the old name and clan, so this points at
//                   the OLD (retired) character. Written by the snow gate (routes/snow.js) the first time a
//                   player with a new character opens the game; read by game.CHARS_SQL.
//                   No FKs (characters and users are system-versioned).
module.exports = {
  name: '0106_snow_identity',
  async up(pool) {
    await pool.query(`CREATE TABLE IF NOT EXISTS snow_identity (
      user_id INT NOT NULL PRIMARY KEY,
      character_id INT NOT NULL,
      KEY snow_identity_char (character_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
  },
};
