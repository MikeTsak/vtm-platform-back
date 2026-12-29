// tests/adminChatLogs.test.js — Admin > Chat Logs: the conversation list, one
// thread at a time in pages, and the search across every message.
const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser, extractSessionCookie } = require('./setup/helpers');

let pool, app, a, b, c, admin, npcId, groupId;

const get = (who, url) => app.inject({ method: 'GET', url: `/api/admin/chat/${url}`, headers: { cookie: who.cookie } });
const json = async (url) => {
  const res = await get(admin, url);
  expect(res.statusCode).toBe(200);
  return res.json();
};
const search = async (q) => (await json(`search?q=${encodeURIComponent(q)}`)).results;

// Three messages share each second, so paging has to break ties by id.
const at = (i) => new Date(Date.UTC(2026, 10, 1, 20, 0, Math.floor(i / 3)));

beforeAll(async () => {
  pool = await setupTestDatabase();
  await truncateAll();
  // truncateAll leaves these, and this file counts every message there is.
  for (const t of ['npc_messages', 'chat_group_messages', 'chat_messages', 'erased_content']) await pool.query(`DELETE FROM ${t}`);
  app = buildTestApp(pool);
  await app.ready();
  a = await registerUser(app);
  b = await registerUser(app);
  c = await registerUser(app);
  admin = await registerUser(app);
  await pool.query("UPDATE users SET role='admin' WHERE id=?", [admin.user.id]);
  const login = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: admin.email, password: admin.password } });
  admin.cookie = extractSessionCookie(login);

  await pool.query("INSERT INTO characters (user_id, name, clan) VALUES (?, 'Marcus', 'Ventrue'), (?, 'Livia', 'Brujah')", [a.user.id, b.user.id]);
  npcId = (await pool.query("INSERT INTO npcs (name, clan) VALUES ('The Harpy', 'Toreador')"))[0].insertId;
  groupId = (await pool.query("INSERT INTO chat_groups (name, created_by) VALUES ('Cabal', ?)", [a.user.id]))[0].insertId;

  // 25 of each kind; in the DM the even ones come from b, and b has read what a sent.
  const n = [...Array(25).keys()];
  await pool.query('INSERT INTO chat_messages (sender_id, recipient_id, body, created_at, read_at) VALUES ?',
    [n.map(i => (i % 2 ? [a.user.id, b.user.id, `dm ${i}`, at(i), at(i)] : [b.user.id, a.user.id, `dm ${i}`, at(i), null]))]);
  await pool.query('INSERT INTO npc_messages (npc_id, user_id, from_side, body, created_at) VALUES ?',
    [n.map(i => [npcId, a.user.id, i % 2 ? 'npc' : 'user', `npc ${i}`, at(i)])]);
  await pool.query('INSERT INTO chat_group_messages (group_id, sender_id, body, created_at) VALUES ?',
    [n.map(i => [groupId, a.user.id, `group ${i}`, at(i)])]);

  // A second, newer DM whose text a GDPR erasure blanked for players.
  const [r] = await pool.query("INSERT INTO chat_messages (sender_id, recipient_id, body, created_at) VALUES (?, ?, '', '2026-12-01 20:00:00')", [c.user.id, a.user.id]);
  await pool.query("INSERT INTO erased_content (user_id, source_table, source_id, source_column, original) VALUES (?, 'chat_messages', ?, 'body', 'Το μυστικό της Λίβια 100% true_story')", [c.user.id, r.insertId]);
});

afterAll(async () => {
  await app.close();
  await teardownTestDatabase();
});

it('is for admins only', async () => {
  for (const url of ['overview', `history/${a.user.id}/${b.user.id}`, 'search?q=dm', `npc/history?npc_id=${npcId}&user_id=${a.user.id}`, `groups/${groupId}/history`]) {
    expect((await get(a, url)).statusCode).toBe(403);
  }
});

it('lists each conversation once, newest first, with its last message and unread counts', async () => {
  const { direct, npc_unread } = await json('overview');
  expect(direct).toHaveLength(2);
  expect(direct[0]).toMatchObject({ user1_id: a.user.id, user2_id: c.user.id, unread: 1, snippet: 'Το μυστικό της Λίβια 100% true_story' });
  expect(direct[1]).toMatchObject({
    user1_id: a.user.id, user2_id: b.user.id, unread: 13, snippet: 'dm 24',
    user1_char_name: 'Marcus', user1_clan: 'Ventrue', user2_char_name: 'Livia', user2_clan: 'Brujah',
  });
  expect(npc_unread.map(x => [x.npc_id, Number(x.unread)])).toEqual([[npcId, 13]]);
});

it('pages every kind of thread back to its start with nothing missing or repeated', async () => {
  const threads = {
    dm: `history/${b.user.id}/${a.user.id}?`, npc: `npc/history?npc_id=${npcId}&user_id=${a.user.id}&`, group: `groups/${groupId}/history?`,
  };
  for (const [kind, url] of Object.entries(threads)) {
    let page = await json(`${url}limit=10`);
    let all = page.messages;
    let requests = 1;
    while (page.has_more) {
      page = await json(`${url}limit=10&before=${all[0].id}`);
      all = [...page.messages, ...all];
      requests++;
    }
    expect(requests).toBe(3);
    expect(all.map(m => m.body)).toEqual([...Array(25).keys()].map(i => `${kind} ${i}`));
    // Opening a search result: that message and everything after it.
    const from = await json(`${url}from=${all[7].id}`);
    expect(from.messages.map(m => m.id)).toEqual(all.slice(7).map(m => m.id));
  }
});

it('reading a thread here does not mark it as read', async () => {
  expect((await json('overview')).direct[1].unread).toBe(13);
});

it('searches DMs, NPC chats and groups, erased originals included', async () => {
  const hits = await search('24');
  expect(hits.map(h => h.mode).sort()).toEqual(['direct', 'group', 'npc']);
  expect(hits.find(h => h.mode === 'direct')).toMatchObject({ body: 'dm 24', from_name: 'Livia', to_name: 'Marcus', sender_id: b.user.id, recipient_id: a.user.id });
  expect(hits.find(h => h.mode === 'npc')).toMatchObject({ npc_id: npcId, npc_name: 'The Harpy', user_id: a.user.id, user_name: 'Marcus' });
  expect(hits.find(h => h.mode === 'group')).toMatchObject({ group_id: groupId, group_name: 'Cabal' });

  expect(await search('ΜΥΣΤΙΚΟ')).toHaveLength(1);
  // Typed % and _ are plain characters.
  expect(await search('100%')).toHaveLength(1);
  expect(await search('true_s')).toHaveLength(1);
  expect(await search('%%')).toHaveLength(0);
  expect(await search('d_ 2')).toHaveLength(0);
  expect(await search('m')).toHaveLength(0);
  expect(await search('dm')).toHaveLength(25);
});
