// services/chatHistory.js
//
// What chat deleted or edited stays in the database as row history (migration
// 0112). Players' queries read the live tables and never see it; the admin chat
// logs read every message ever, through these pieces of SQL.
//
// ponytail: a message deleted before its character retired keeps the login it
// was sent from, so it shows under that player's current character. History
// rows can't be rewritten; join on ROW_END against users if it ever matters.
const { REMOVED } = require('./userErasure');

// `FROM ${ever('chat_messages', 'm')} WHERE ${newest('chat_messages', 'm')}`:
// each row once, as it is now or as it was when it was deleted.
const ever = (table, alias) => `${table} FOR SYSTEM_TIME ALL AS ${alias}`;
const newest = (table, alias) =>
  `${alias}.ROW_END = (SELECT MAX(nv.ROW_END) FROM ${table} FOR SYSTEM_TIME ALL AS nv WHERE nv.id = ${alias}.id)`;
// A live row's ROW_END is the far future.
const isDeleted = (alias) => `${alias}.ROW_END <= NOW(6)`;
const deletedAt = (alias) => `IF(${isDeleted(alias)}, ${alias}.ROW_END, NULL) AS deleted_at`;

// Adds `versions` to the messages that were edited: [{ body, until }], the
// original first, `until` being when the next text replaced it.
async function addVersions(pool, table, messages) {
  const edited = messages.filter((m) => m.edited);
  if (!edited.length) return messages;
  const [rows] = await pool.query(
    `SELECT h.id, h.body, h.ROW_END AS until FROM ${ever(table, 'h')} WHERE h.id IN (?) ORDER BY h.id, h.ROW_END`,
    [edited.map((m) => m.id)]
  );
  for (const m of edited) {
    const texts = [];
    for (const r of rows) {
      // An erasure's placeholder is no edit; nor is a row that changed elsewhere (a pin, a retirement).
      if (r.id !== m.id || r.body === REMOVED) continue;
      const last = texts[texts.length - 1];
      if (last?.body === r.body) last.until = r.until;
      else texts.push({ body: r.body, until: r.until });
    }
    if (texts.length && texts[texts.length - 1].body === m.body) texts.pop(); // the text shown
    m.versions = texts;
  }
  return messages;
}

module.exports = { ever, newest, isDeleted, deletedAt, addVersions };
