// Nothing a person wrote is ever really deleted, and an edit keeps the text it
// replaced (user, 2026-12-31, after a player deleted a group chat with 353
// messages). Extends the row history of 0051 to the chat, email and log tables:
// DELETE and UPDATE stay as they are in the routes, players' queries see only
// the live rows, and the database keeps every earlier version:
//   SELECT * FROM chat_group_messages FOR SYSTEM_TIME ALL WHERE group_id = 34;
// Admin > Chat Logs reads it (services/chatHistory.js).
//
// Lossless, and history starts when this runs: what was deleted or edited
// before is only in the backups.
//
// Not kept, on purpose: accounts, sessions, push and login codes (an erasure
// must really remove them, services/userErasure.js), unsent drafts, and
// personal toggles (blocks, mutes, saved messages, wishlists).
//
// Re-running is a no-op; a partial run resumes where it stopped (see 0051).

const LOCK_WAIT_S = 30;

// table -> columns that change without anyone editing anything (a read
// receipt, a thread's stamp): those updates write no history row.
const KEEP = {
  chat_messages: ['read_at', 'delivered_at'],
  chat_groups: [],
  chat_group_members: ['last_read_at'],
  chat_group_messages: [],
  chat_message_reactions: [],
  npc_messages: ['read_at', 'delivered_at'],
  email_identities: [],
  email_threads: ['updated_at'],
  email_messages: ['is_read'],
  anonymous_notes: ['read_at'],
  dice_rolls: [],
  xp_log: [],
  coterie_xp_log: [],
  court_ghoul_registry: [],
  domains: [],
  domain_members: [],
  domain_incidents: [],
  hunt_group_members: [],
  event_attendance: [],
  elysium_invitation_versions: [],
  ghoul_feedings: [],
  inventory_transfers: [],
  ticket_events: [], // go with their event, unless it has orders
  ticket_types: [],
};

module.exports = {
  name: '0112_keep_deleted',
  KEEP,
  async up(pool) {
    const { log } = require('../../logger');
    const conn = await pool.getConnection();
    try {
      await conn.query(`SET SESSION lock_wait_timeout = ${LOCK_WAIT_S}`);
      // Without this a versioned table refuses every ALTER.
      await conn.query('SET SESSION system_versioning_alter_history = KEEP');
      for (const [table, quiet] of Object.entries(KEEP)) {
        const [[info]] = await conn.query(
          'SELECT TABLE_TYPE AS type FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?', [table]);
        if (!info) { log.warn('0112: table not here, skipped', { table }); continue; }
        if (info.type === 'BASE TABLE') await conn.query(`ALTER TABLE \`${table}\` ADD SYSTEM VERSIONING`);
        // Each column exactly as this server defines it: production's oldest
        // tables differ from the baseline (see 0081).
        const [[create]] = await conn.query(`SHOW CREATE TABLE \`${table}\``);
        const lines = create['Create Table'].split('\n').map((l) => l.trim().replace(/,$/, ''));
        const columns = [];
        for (const col of quiet) {
          const def = lines.find((l) => l.startsWith(`\`${col}\` `));
          if (!def) throw new Error(`0112: ${table}.${col} not found`);
          if (!/WITHOUT SYSTEM VERSIONING/.test(def)) columns.push(`MODIFY COLUMN ${def} WITHOUT SYSTEM VERSIONING`);
        }
        if (columns.length) await conn.query(`ALTER TABLE \`${table}\` ${columns.join(', ')}`);
      }
    } finally {
      await conn.query('SET SESSION lock_wait_timeout = DEFAULT, system_versioning_alter_history = DEFAULT').catch(() => {});
      conn.release();
    }
  },
};
