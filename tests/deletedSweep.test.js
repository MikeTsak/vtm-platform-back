// tests/deletedSweep.test.js — what is deleted, or replaced by an edit, stays in
// the database (migration 0112) and never leaves the backend for anyone but an
// admin: the whole app is built, EVERY GET route is called with the deleted rows'
// ids, and every chat action is tried on them. The person who deleted it gets
// nothing back either.
//
// Positive control: the same rows, not deleted ('kvw'), which the same sweep must find.
const { setupTestDatabase, truncateAll } = require('./setup/testDb');
const { registerUser, extractSessionCookie } = require('./setup/helpers');
const { buildApp } = require('../app');

const GONE = /zqx/i;
const CONTROL = /kvw-[a-z]+/gi;
let pool, app, author, other, court, admin, npc, identity;
const routes = [], ids = {}, values = new Set();

const call = (who, method, url, payload) => app.inject({ method, url, payload, headers: who ? { cookie: who.cookie } : {} });
const insert = async (sql, params) => (await pool.query(sql, params))[0].insertId;

async function seed(m) {
  const A = author.user.id, B = other.user.id;
  const media = (n) => insert("INSERT INTO chat_media (uploader_id, filename, mime, size, data_url) VALUES (?, ?, 'image/webp', 1, ?)", [A, `${m}-${n}.webp`, `https://img.miketsak.gr/uploads/${m}-${n}.webp`]);
  const r = {};
  r.media = await media('photo');
  r.dm = await insert('INSERT INTO chat_messages (sender_id, recipient_id, body, attachment_id, is_pinned, pinned_at) VALUES (?, ?, ?, ?, 1, NOW())', [A, B, `${m}-dm`, r.media]);
  r.reply = await insert("INSERT INTO chat_messages (sender_id, recipient_id, body, reply_to_id) VALUES (?, ?, 'an answer', ?)", [B, A, r.dm]);
  const seat = (g) => pool.query('INSERT INTO chat_group_members (group_id, user_id) VALUES (?, ?), (?, ?), (?, ?)', [g, A, g, B, g, court.user.id]);
  r.group = await insert('INSERT INTO chat_groups (name, created_by) VALUES (?, ?)', [`${m}-groupname`, A]); // deleted whole
  await seat(r.group);
  r.inGroup = await insert('INSERT INTO chat_group_messages (group_id, sender_id, body) VALUES (?, ?, ?)', [r.group, B, `${m}-ingroup`]);
  r.kept = await insert("INSERT INTO chat_groups (name, created_by) VALUES ('Still here', ?)", [A]); // loses one message
  await seat(r.kept);
  r.groupMsg = await insert('INSERT INTO chat_group_messages (group_id, sender_id, body, is_pinned, pinned_at) VALUES (?, ?, ?, 1, NOW())', [r.kept, A, `${m}-groupmsg`]);
  r.npcMsg = await insert("INSERT INTO npc_messages (npc_id, user_id, from_side, body) VALUES (?, ?, 'user', ?)", [npc, A, `${m}-npcmsg`]);
  r.thread = await insert('INSERT INTO email_threads (user_id, identity_id, subject) VALUES (?, ?, ?)', [A, identity, `${m}-subject`]);
  r.email = await insert("INSERT INTO email_messages (thread_id, sender_type, body) VALUES (?, 'user', ?)", [r.thread, `${m}-email`]);
  r.rumor = await insert('INSERT INTO rumors (author_id, title, body) VALUES (?, ?, ?)', [B, `${m}-rumor`, `${m}-rumorbody`]);
  r.news = await insert("INSERT INTO news_entries (author_id, type, title, body, published_at, is_private) VALUES (?, 'news', ?, ?, NOW(), 0)", [B, `${m}-news`, `${m}-newsbody`]);
  r.note = await insert('INSERT INTO anonymous_notes (user_id, sender_id, body) VALUES (?, ?, ?)', [A, admin.user.id, `${m}-note`]);
  for (const [table, id] of [['chat_messages', r.dm], ['chat_group_messages', r.groupMsg], ['chat_group_messages', r.inGroup], ['npc_messages', r.npcMsg]]) {
    await pool.query('INSERT INTO chat_message_reactions (message_table, message_id, user_id, emoji) VALUES (?, ?, ?, ?)', [table, id, A, `${m}-emoji`]);
    await pool.query('INSERT INTO chat_saved_messages (user_id, message_table, message_id) VALUES (?, ?, ?)', [A, table, id]);
  }
  Object.values(r).forEach((v) => values.add(v));
  return r;
}

beforeAll(async () => {
  pool = await setupTestDatabase();
  await truncateAll();
  const none = async () => {};
  app = buildApp({
    imageClient: { uploadImage: async () => ({ success: false }), deleteImage: async () => { throw new Error('deleting keeps the image'); } },
    authLimiter: none, moderateLimiter: none, uploadLimiter: none, readLimiter: none, buyLimiter: none,
    broadcastNtfyAlert: () => {}, sendPushNotification: none, sendResetEmailWithEmailJS: none,
  });
  app.addHook('onRoute', (r) => routes.push(r));
  await app.ready();
  [author, other, court, admin] = [await registerUser(app), await registerUser(app), await registerUser(app), await registerUser(app)];
  for (const [who, role] of [[court, 'courtuser'], [admin, 'admin']]) {
    await pool.query('UPDATE users SET role=? WHERE id=?', [role, who.user.id]);
    who.cookie = extractSessionCookie(await call(null, 'POST', '/api/auth/login', { email: who.email, password: who.password }));
  }
  for (const [who, name] of [[author, 'Marcus'], [other, 'Livia'], [court, 'Courtier']]) {
    values.add(await insert("INSERT INTO characters (user_id, name, clan, xp, sheet) VALUES (?, ?, 'Brujah', 40, '{\"is_active\":true}')", [who.user.id, name]));
    values.add(who.user.id);
  }
  npc = await insert("INSERT INTO npcs (name, clan) VALUES ('The Harpy', 'Toreador')");
  identity = await insert('INSERT INTO email_identities (email_address, display_name) VALUES (?, ?)', [`sweep-${Date.now()}@example.test`, 'Sweep']);
  values.add(npc); values.add(identity);
  ids.gone = await seed('zqx');
  ids.control = await seed('kvw');

  // An edit: the text it replaced must not come back either.
  ids.edited = await insert("INSERT INTO chat_messages (sender_id, recipient_id, body) VALUES (?, ?, 'zqx-firstdraft')", [author.user.id, court.user.id]);
  values.add(ids.edited);
  expect((await call(author, 'PUT', `/api/chat/messages/${ids.edited}`, { table: 'chat_messages', body: 'kvw-edited' })).statusCode).toBe(200);

  // Deleted the way people delete them.
  const g = ids.gone;
  for (const [who, url] of [
    [author, `/api/chat/messages/${g.dm}?table=chat_messages`], [author, `/api/chat/messages/${g.groupMsg}?table=chat_group_messages`],
    [author, `/api/chat/messages/${g.npcMsg}?table=npc_messages`], [author, `/api/chat/groups/${g.group}`],
    [author, `/api/emails/messages/${g.email}`], [admin, `/api/rumors/${g.rumor}`], [admin, `/api/news/${g.news}`], [admin, `/api/admin/notes/${g.note}`],
  ]) expect([url, (await call(who, 'DELETE', url)).statusCode]).toEqual([url, 200]);
}, 60000);

afterAll(() => app?.close());

async function sweep(who) {
  const urls = [];
  for (const r of routes) {
    if (![].concat(r.method).includes('GET') || /\/stream$/.test(r.url) || r.url.includes('*')) continue;
    let paths = [r.url];
    for (const p of r.url.match(/:[A-Za-z_]+/g) || []) paths = paths.flatMap((u) => [...values].map((v) => u.replace(p, v)));
    for (const p of paths.slice(0, 800)) for (const q of ['', '?q=z&search=z&limit=all', '?q=k&search=k&limit=50']) urls.push(p + q);
  }
  // The routes that name the conversation in the query.
  for (const kind of ['search', 'media-list', 'pinned']) for (const v of values) for (const by of ['user_id', 'group_id', 'npc_id']) urls.push(`/api/chat/${kind}?${by}=${v}&q=zq`);
  const hits = [], seen = new Set();
  let ok = 0;
  for (let i = 0; i < urls.length; i += 16) {
    await Promise.all(urls.slice(i, i + 16).map(async (url) => {
      const res = await Promise.race([call(who, 'GET', url), new Promise((done) => { setTimeout(() => done(null), 5000); })]);
      if (!res) return;
      if (res.statusCode === 200) ok++;
      if (res.statusCode === 429) hits.push({ url, why: 'rate limited: would hide a leak' });
      const text = `${res.body}\n${res.headers.location || ''}`;
      for (const k of text.match(CONTROL) || []) seen.add(k.toLowerCase());
      const at = text.search(GONE);
      if (at >= 0) hits.push({ url, near: text.slice(Math.max(0, at - 100), at + 40) });
    }));
  }
  return { hits, seen: [...seen].sort(), requests: urls.length, ok };
}

const PUBLIC = ['kvw-news', 'kvw-newsbody', 'kvw-rumor', 'kvw-rumorbody'];
const GROUPS = ['kvw-groupname', 'kvw-ingroup', 'kvw-groupmsg'];
it.each([
  ['the player who deleted it', () => author, [...PUBLIC, ...GROUPS, 'kvw-dm', 'kvw-photo', 'kvw-npcmsg', 'kvw-email', 'kvw-subject', 'kvw-note', 'kvw-edited']],
  ['the player it was sent to', () => other, [...PUBLIC, ...GROUPS, 'kvw-dm', 'kvw-photo']],
  ['a court user', () => court, [...PUBLIC, ...GROUPS, 'kvw-npcmsg', 'kvw-edited']],
  ['a visitor', () => null, []],
])('no GET route gives anything deleted back to %s', async (_label, who, reached) => {
  const { hits, seen, requests, ok } = await sweep(who());
  console.log(`[deleted sweep] ${requests} requests, ${ok} OK, control seen: ${seen.join(' ')}`);
  expect(seen).toEqual(expect.arrayContaining(reached));
  expect(hits).toEqual([]);
}, 300000);

it('no chat action answers with, or works on, a deleted message', async () => {
  const kinds = { dm: ['chat_messages', 'dm'], group: ['chat_group_messages', 'inGroup'], npc: ['npc_messages', 'npcMsg'] };
  for (const who of [author, other, court]) {
    for (const [kind, [table, key]] of Object.entries(kinds)) {
      const id = ids.gone[key];
      const tries = [
        ['PUT', `/api/chat/messages/${id}`, { table, body: 'again' }], ['DELETE', `/api/chat/messages/${id}?table=${table}`],
        ['POST', `/api/chat/messages/${id}/reactions`, { table, emoji: 'fire' }], ['POST', `/api/chat/messages/${id}/pin`, { table }],
        ['POST', `/api/chat/messages/${id}/save`, { table }],
        ['POST', '/api/chat/messages', { recipient_id: who === other ? author.user.id : other.user.id, forward_of: { kind, id } }],
      ];
      for (const [method, url, payload] of tries) {
        const res = await call(who, method, url, payload);
        expect([method, url, res.statusCode >= 400]).toEqual([method, url, true]);
        expect(res.body).not.toMatch(GONE);
      }
      const batch = await call(who, 'POST', '/api/chat/messages/reactions/batch', { table, ids: [id, ids.control[key]] });
      expect(batch.body).not.toMatch(GONE);
      if (who === author) expect(batch.body).toContain('kvw-emoji');
      if (who !== author && kind === 'npc') expect(batch.json().reactions).toEqual({}); // someone else's conversation
    }
    expect((await call(who, 'POST', `/api/chat/groups/${ids.gone.group}/messages`, { body: 'hello?' })).statusCode).toBeGreaterThanOrEqual(400);
  }
});

it("a deleted message's image is served to no player, and still to a Storyteller", async () => {
  for (const url of [`/api/chat/media/${ids.gone.media}`, `/api/chat/media/${ids.gone.media}/info`]) {
    for (const who of [author, other, court]) expect((await call(who, 'GET', url)).statusCode).toBe(404);
    expect((await call(admin, 'GET', url)).statusCode).toBeLessThan(400);
  }
  // Not sent yet: its uploader still sees it.
  const fresh = await insert("INSERT INTO chat_media (uploader_id, mime, size, data_url) VALUES (?, 'image/webp', 1, 'https://img.miketsak.gr/uploads/fresh.webp')", [author.user.id]);
  expect((await call(author, 'GET', `/api/chat/media/${fresh}/info`)).statusCode).toBe(200);
  expect((await call(other, 'GET', `/api/chat/media/${fresh}/info`)).statusCode).toBe(404);
});

it('the admin chat logs still have it, and only they do', async () => {
  const url = `/api/admin/chat/groups/${ids.gone.group}/history`;
  expect((await call(admin, 'GET', url)).body).toContain('zqx-ingroup');
  for (const who of [author, other, court, null]) expect((await call(who, 'GET', url)).statusCode).toBeGreaterThanOrEqual(400);
});
