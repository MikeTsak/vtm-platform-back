// back/migrations/list/0088_merge_account_31_into_43.js
// Migration 0088: one player, two accounts. Account 31 played Matteo De Luca
// (char 42, Final Death); not knowing a dead character's player may start a
// new one on the same account, the player signed up again as account 43 for
// Edward Reed (char 54). This folds them into one: account 43.
//
// Account 31 becomes Matteo's archive account (users.archived_character_id,
// migration 0075). Its comms are already all Matteo's, so nothing moves: the
// archive account wears his name, cannot log in and is left out of user lists.
// retireCharacter does the rest as for any retirement (portrait onto the
// character, coteries, domains, pending requests), then Matteo's owner becomes
// account 43, so he shows in that account's archive (/character/archive/42).
// Signatures read by time (boons, decrees, court, Elysium) move to 43, where
// they resolve to Matteo before Oct 11. Other history (dice, XP log, sessions)
// stays on account 31 = Matteo; those rows also carry character_id. Discord link moves to 43. Login email stays account 43's.
//
// Guarded on the exact state seen on prod 2026-11-21; anywhere else (test DB,
// a second run) it does nothing.
const { log } = require('../../logger');
const { retireCharacter } = require('../../services/characterRetirement');

const OLD_USER = 31, NEW_USER = 43, DEAD_CHAR = 42, LIVE_CHAR = 54;
// Every account column read through characterAtSql (grep it when adding one).
const SIGNATURES = [
  ['boons', 'recorded_by'], ['boons', 'resolved_by'],
  ['blood_hunts', 'proposed_by'], ['blood_hunts', 'ratified_by'],
  ['court_wanted', 'posted_by'], ['court_ghoul_registry', 'updated_by'],
  ['news_entries', 'author_id'],
  ['elysium_invitation_versions', 'actor_id'], ['elysium_invitation_reads', 'user_id'],
];

module.exports = {
  name: '0088_merge_account_31_into_43',
  async up(pool) {
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      const [[dead]] = await conn.query(
        'SELECT id FROM characters WHERE id = ? AND user_id = ? AND is_deceased = 1 FOR UPDATE', [DEAD_CHAR, OLD_USER]);
      const [[live]] = await conn.query(
        'SELECT id FROM characters WHERE id = ? AND user_id = ? FOR UPDATE', [LIVE_CHAR, NEW_USER]);
      const [users] = await conn.query(
        'SELECT id, discord_id FROM users WHERE id IN (?, ?) AND archived_character_id IS NULL FOR UPDATE', [OLD_USER, NEW_USER]);
      if (!dead || !live || users.length !== 2) {
        await conn.rollback();
        log.info('0088: accounts 31/43 not in the expected state, nothing to merge');
        return;
      }
      const discord = users.find((u) => u.id === OLD_USER).discord_id;

      // Archive account first, so retireCharacter reuses it instead of making one
      // (and its comms move 31 -> 31, i.e. stay put).
      await conn.query(
        `UPDATE users SET archived_character_id = ?, email = ?, password_hash = '!',
                token_version = token_version + 1, discord_id = NULL
          WHERE id = ?`,
        [DEAD_CHAR, `archived-character-${DEAD_CHAR}@archive.invalid`, OLD_USER]);
      if (!(await retireCharacter(conn, DEAD_CHAR))) throw new Error('0088: retireCharacter refused char 42');
      // Retired around when Edward was made (the account switch), not today.
      await conn.query(
        `UPDATE characters SET retired_user_id = ?,
                retired_at = (SELECT created_at FROM (SELECT created_at FROM characters WHERE id = ?) x)
          WHERE id = ?`, [NEW_USER, LIVE_CHAR, DEAD_CHAR]);
      await conn.query('UPDATE users SET discord_id = COALESCE(discord_id, ?) WHERE id = ?', [discord, NEW_USER]);
      // Signatures read back with characterAtSql(account, time) must name account
      // 43 now, which resolves to Matteo before Oct 11 and Edward after.
      for (const [table, col] of SIGNATURES) {
        await conn.query(`UPDATE IGNORE \`${table}\` SET \`${col}\` = ? WHERE \`${col}\` = ?`, [NEW_USER, OLD_USER]);
      }
      await conn.commit();
      log.ok('0088: account 31 (Matteo De Luca) merged into account 43');
    } catch (e) {
      await conn.rollback();
      throw e;
    } finally {
      conn.release();
    }
  },
};
