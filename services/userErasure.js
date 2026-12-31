// services/userErasure.js
//
// Erasing a player on request (GDPR), migration 0108. The user's decision
// (12-21): the database keeps everything for the Storytellers, but nothing of
// it is ever served to a player or court user again. Their characters stay
// (retired); the one in play keeps its name in the court hierarchy and in chat
// (user 12-22), older ones keep it only in the court. Everything they
// wrote or showed (DMs, group messages and forwarded copies of them, rumors,
// news, domain codex, downtimes, the domains map's previous owner) is blanked
// to REMOVED in the live rows, and every image (portraits, chat images, rumor
// and news media) is taken off the live rows and deleted from the image CDN.
// The originals, image files included, go to erased_content, which only admin
// routes read (Admin > Users, the admin chat logs, the admin export).
// Real-world identity is gone for good: email, name, Discord id, password,
// push endpoints and the identity change log.
//
// Players see the placeholder because the live rows hold it: no read path has
// to remember to mask (tests/userErasure.test.js sweeps every GET route).
// Chat names: chat joins an archive account to its character only while
// erased_at IS NULL (routes/chat.js, npcChat.js, services/chatForward.js), so
// the in-play character's archive account is left unstamped: chat keeps it a
// contact in play, under its name, until the story ends it (erasedInPlayAccount).
//
// Private comms (NPC threads, ST emails, notes, drafts, premonitions) stay as
// they are: only the erased account could read them.

const { retireCharacter } = require('./characterRetirement');
const { deleteCdnAsset } = require('../utils/cdnMedia');

const REMOVED = '[meta: removed after request from user]';

// The character (alias c) a GDPR-erased player had in play: eraseUser stamps
// the login's erased_at with its retired_at. It stays a court member and a chat
// contact until the story ends it (routes/camarilla.js, routes/chat.js).
const ERASED_IN_PLAY = 'EXISTS (SELECT 1 FROM users eu WHERE eu.id = c.retired_user_id AND eu.erased_at = c.retired_at)';
// The same, for that character's archive account (alias u).
const erasedInPlayAccount = (u) => `EXISTS (SELECT 1 FROM characters c WHERE c.id = ${u}.archived_character_id AND ${ERASED_IN_PLAY})`;

// [table, row key, owner column, owned by 'accounts' (the login and its
// characters' archive accounts) or 'chars' (its characters), { column: value it is blanked to }]
const CONTENT = [
  ['chat_messages', 'id', 'sender_id', 'accounts', { body: REMOVED }],
  ['chat_group_messages', 'id', 'sender_id', 'accounts', { body: REMOVED }],
  ['chat_media', 'id', 'uploader_id', 'accounts', { data_url: null, data: null, filename: null }],
  ['rumors', 'id', 'author_id', 'accounts', { title: REMOVED, body: REMOVED, media_url: null }],
  ['news_entries', 'id', 'author_id', 'accounts', { title: REMOVED, subtitle: null, body: REMOVED, journalist_name: null, media_url: null }],
  // A codex line and the domains map's "previously held by" name the character.
  ['domain_codex_entries', 'id', 'user_id', 'accounts', { text: REMOVED, character_id: null }],
  ['domain_claims', 'division', 'previous_owner_character_id', 'chars', { previous_owner_name: REMOVED }],
  ['downtimes', 'id', 'character_id', 'chars', { title: REMOVED, body: REMOVED }],
  // The table's roll feed shows the roller's name (never NULL: it falls back to characters.name).
  ['dice_rolls', 'id', 'user_id', 'accounts', { character_name: REMOVED, note: REMOVED }],
  // A secret gift never names its sender (routes/snow.js /api/snow/me).
  ['snow_gifts', 'id', 'from_char', 'chars', { note: REMOVED, secret: 1 }],
  ['retainers', 'id', 'character_id', 'chars', { avatar: null, avatar_url: null, avatar_url_thumb: null }],
  // Portraits: the account's, its archive accounts' and its characters' (the court hierarchy's).
  ['users', 'id', 'id', 'accounts', { avatar: null, avatar_url: null, avatar_url_thumb: null }],
  ['characters', 'id', 'id', 'chars', { avatar_url: null, avatar_url_thumb: null, image_url: null }],
];
// Columns holding an image address; archiveImages keeps their files.
const URL_COLUMNS = ['avatar_url', 'avatar_url_thumb', 'image_url', 'data_url', 'media_url'];
const CDN_HOST = 'img.miketsak.gr'; // utils/cdnMedia.js deleteCdnAsset deletes only these
// Rows a person deleted before asking are out of the live tables, but their image
// files are still on the CDN (row history, migrations 0051 and 0112): those go too.
const DELETED_IMAGES = [
  ['rumors', 'author_id', 'accounts', ['media_url']],
  ['news_entries', 'author_id', 'accounts', ['media_url']],
  ['retainers', 'character_id', 'chars', ['avatar_url', 'avatar_url_thumb']],
];
// Copies others forwarded ("Forwarded from Marcus", services/chatForward.js)
// keep no source id: matched by the label and the very same text.
const FORWARD_TABLES = ['chat_messages', 'chat_group_messages', 'npc_messages'];

// Copies each column of the rows `where` picks to erased_content, then blanks them.
async function blank(conn, userId, table, key, where, params, cols) {
  for (const col of Object.keys(cols)) {
    await conn.query(
      `INSERT INTO erased_content (user_id, source_table, source_id, source_column, original)
       SELECT ?, ?, \`${key}\`, ?, \`${col}\` FROM \`${table}\` WHERE ${where} AND \`${col}\` IS NOT NULL`,
      [userId, table, col, ...params]
    );
  }
  const set = Object.keys(cols).map((c) => `\`${c}\` = ?`).join(', ');
  const [r] = await conn.query(`UPDATE \`${table}\` SET ${set} WHERE ${where}`, [...Object.values(cols), ...params]);
  return r.affectedRows;
}

// Rows only the account itself used: sign-in, push, cached responses.
const DELETE_BY_USER = ['user_push_subscriptions', 'push_subscriptions', 'password_resets', 'debug_login_codes', 'idempotency_keys'];

// Runs inside the caller's transaction. Returns null when the account may not
// be erased (missing, an admin, an archive account, already erased), else
// { characters, rows }. After commit, call archiveImages.
async function eraseUser(conn, userId) {
  const [[user]] = await conn.query(
    'SELECT id, role, display_name, archived_character_id, erased_at FROM users WHERE id = ? FOR UPDATE', [userId]
  );
  if (!user || user.role === 'admin' || user.archived_character_id || user.erased_at) return null;

  // The current character leaves play the usual way: coteries, domains and
  // pending requests, and its comms move to its archive account.
  const [[current]] = await conn.query('SELECT id FROM characters WHERE user_id = ?', [userId]);
  if (current) await retireCharacter(conn, current.id);

  const [chars] = await conn.query('SELECT id, name FROM characters WHERE user_id = ? OR retired_user_id = ?', [userId, userId]);
  const charIds = chars.map((c) => c.id);
  const [archives] = charIds.length
    ? await conn.query('SELECT id FROM users WHERE archived_character_id IN (?)', [charIds])
    : [[]];
  const accounts = [userId, ...archives.map((a) => a.id)];

  // No fate is set here: the character stays in the court as it was (name,
  // titles, clan) until the story kills, exiles or hunts it. The account's
  // erased_at is the current character's retired_at, which is how the players'
  // roster tells that character from older retirements (routes/camarilla.js).
  const [[stamp]] = await conn.query(
    'SELECT COALESCE((SELECT retired_at FROM characters WHERE id = ?), NOW()) AS at', [current ? current.id : 0]
  );

  let rows = 0;
  for (const [table, key, owner, by, cols] of CONTENT) {
    const ids = by === 'chars' ? charIds : accounts;
    if (ids.length) rows += await blank(conn, userId, table, key, `\`${owner}\` IN (?)`, [ids], cols);
  }
  // Their addresses go where archiveImages looks; the rows themselves are history already.
  for (const [table, owner, by, cols] of DELETED_IMAGES) {
    const ids = by === 'chars' ? charIds : accounts;
    for (const col of ids.length ? cols : []) {
      await conn.query(
        `INSERT INTO erased_content (user_id, source_table, source_id, source_column, original)
         SELECT DISTINCT ?, ?, h.id, ?, h.\`${col}\` FROM \`${table}\` FOR SYSTEM_TIME ALL AS h
          WHERE h.\`${owner}\` IN (?) AND h.\`${col}\` IS NOT NULL AND NOT EXISTS (SELECT 1 FROM \`${table}\` live WHERE live.id = h.id)`,
        [userId, table, col, ids]
      );
    }
  }
  const [texts] = await conn.query(
    `SELECT DISTINCT CONVERT(original USING utf8mb4) AS t FROM erased_content
      WHERE user_id = ? AND source_column = 'body' AND source_table IN ('chat_messages', 'chat_group_messages')`, [userId]
  );
  const names = [user.display_name, ...chars.map((c) => c.name)];
  if (texts.length) {
    for (const table of FORWARD_TABLES) {
      rows += await blank(conn, userId, table, 'id', 'forwarded_from IN (?) AND body IN (?)',
        [names, texts.map((r) => r.t)], { body: REMOVED, forwarded_from: REMOVED });
    }
  }

  // Older characters' archive accounts stop wearing their name in chat; the
  // one in play keeps it (user 12-22).
  await conn.query(
    'UPDATE users SET display_name = ?, erased_at = NOW() WHERE id IN (?) AND id <> ? AND archived_character_id <> ?',
    [REMOVED, accounts, userId, current ? current.id : 0]
  );
  // The login itself: no way back in ('!' is no bcrypt hash), every session ended.
  await conn.query(
    `UPDATE users SET email = ?, display_name = ?, password_hash = '!', role = 'user', discord_id = NULL,
            push_settings = NULL, ntfy_topic = NULL, ntfy_subscribed_npcs = NULL,
            token_version = token_version + 1, erased_at = ?
      WHERE id = ?`,
    [`erased-${userId}@erased.invalid`, REMOVED, stamp.at, userId]
  );
  // Their seat at a running live session (its player list names the character).
  // Ended sessions keep it: only admins read those.
  await conn.query(
    `DELETE p FROM live_session_participants p JOIN live_sessions s ON s.id = p.session_id
      WHERE p.user_id IN (?) AND IFNULL(s.status, 'active') <> 'ended'`, [accounts]
  );
  for (const table of DELETE_BY_USER) {
    await conn.query(`DELETE FROM \`${table}\` WHERE user_id IN (?)`, [accounts]);
  }
  // Last: the update above made the users trigger log the old email and name.
  await conn.query('DELETE FROM user_change_log WHERE user_id IN (?)', [accounts]);

  return { characters: charIds.length, rows };
}

const isOurCdn = (url) => {
  try { return new URL(url).hostname === CDN_HOST; } catch { return false; }
};

// Live rows that may show an image someone else still uses (a reused portrait
// or news picture): that file stays on the CDN.
const IMAGE_USES = [
  ['users', ['avatar_url', 'avatar_url_thumb']], ['characters', ['avatar_url', 'avatar_url_thumb', 'image_url']],
  ['npcs', ['avatar_url', 'avatar_url_thumb', 'image_url']], ['retainers', ['avatar_url', 'avatar_url_thumb']],
  ['chat_media', ['data_url']], ['rumors', ['media_url']], ['news_entries', ['media_url']], ['chat_groups', ['avatar_url']],
];
async function stillUsed(pool, url) {
  for (const [table, cols] of IMAGE_USES) {
    const [[hit]] = await pool.query(`SELECT 1 AS x FROM \`${table}\` WHERE ? IN (${cols.map((c) => `\`${c}\``).join(', ')}) LIMIT 1`, [url]);
    if (hit) return true;
  }
  return false;
}

// After commit: every image the erasure took off the live rows is copied into
// erased_content (source_column '<column>:file', admin only) and deleted from
// the CDN, so its old address serves nothing to anyone. A file the CDN can't
// return is still deleted: never served again outweighs keeping a copy.
// Images elsewhere (a pasted outside link) are not ours to fetch or delete.
async function archiveImages(pool, userId, imageClient, log) {
  const [rows] = await pool.query(
    `SELECT source_table, source_id, source_column, CONVERT(original USING utf8mb4) AS url
       FROM erased_content WHERE user_id = ? AND source_column IN (?)`, [userId, URL_COLUMNS]
  );
  const done = new Set();
  for (const r of rows) {
    if (!isOurCdn(r.url) || done.has(r.url)) continue;
    done.add(r.url);
    try {
      const res = await fetch(r.url, { signal: AbortSignal.timeout(20000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      await pool.query(
        'INSERT INTO erased_content (user_id, source_table, source_id, source_column, original) VALUES (?, ?, ?, ?, ?)',
        [userId, r.source_table, r.source_id, `${r.source_column}:file`, Buffer.from(await res.arrayBuffer())]
      );
    } catch (e) {
      log?.warn?.('Erasure: image not archived, deleting anyway', { user_id: userId, url: r.url, error: e.message });
    }
    if (await stillUsed(pool, r.url)) {
      log?.warn?.('Erasure: image kept on the CDN, another live row still shows it', { user_id: userId, url: r.url });
      continue;
    }
    await deleteCdnAsset(imageClient, r.url, log);
  }
  return done.size;
}

// What an erasure kept, as admin routes list it: text as text; image files
// and legacy blobs by size, fetched one at a time by id
// (GET /api/admin/erased-content/:id/file).
const BINARY = "(source_column IN ('data', 'avatar') OR source_column LIKE '%:file')";
const ERASED_ITEMS_SQL = `SELECT id, source_table, source_id, source_column, erased_at,
       IF(${BINARY}, NULL, CONVERT(original USING utf8mb4)) AS original,
       IF(${BINARY}, LENGTH(original), NULL) AS bytes
  FROM erased_content WHERE user_id = ? ORDER BY source_table, source_id, id`;

module.exports = { eraseUser, archiveImages, REMOVED, ERASED_ITEMS_SQL, ERASED_IN_PLAY, erasedInPlayAccount };
