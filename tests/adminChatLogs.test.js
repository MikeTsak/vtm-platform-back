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
  // Nor the deleted rows of an earlier run, which the logs show too.
  for (const t of ['npc_messages', 'chat_group_messages', 'chat_messages']) await pool.query(`DELETE HISTORY FROM ${t}`);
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

describe('deleted and edited messages (migration 0112)', () => {
  const call = (who, method, url, payload) => app.inject({ method, url, payload, headers: { cookie: who.cookie } });
  const threads = () => ({
    chat_messages: { post: '/api/chat/messages', extra: { recipient_id: b.user.id }, log: `history/${a.user.id}/${b.user.id}?limit=50`, mine: `/api/chat/history/${b.user.id}` },
    chat_group_messages: { post: `/api/chat/groups/${groupId}/messages`, log: `groups/${groupId}/history?limit=50`, mine: `/api/chat/groups/${groupId}/history` },
  });
  const history = async (table, id) => (await pool.query(`SELECT body FROM ${table} FOR SYSTEM_TIME ALL WHERE id = ? ORDER BY ROW_END`, [id]))[0].map(r => r.body);

  beforeAll(() => pool.query('INSERT INTO chat_group_members (group_id, user_id) VALUES (?, ?), (?, ?)', [groupId, a.user.id, groupId, b.user.id]));

  it('keeps every text of an edited, then deleted message: admins read it, players never do', async () => {
    for (const [table, t] of Object.entries(threads())) {
      const res = await call(a, 'POST', t.post, { body: 'the first text', ...t.extra });
      expect(res.statusCode).toBeLessThan(300);
      const [[{ id }]] = await pool.query(`SELECT MAX(id) AS id FROM ${table}`);
      for (const body of ['the second text', 'the last text']) {
        expect((await call(a, 'PUT', `/api/chat/messages/${id}`, { table, body })).statusCode).toBe(200);
      }
      // A pin changes the row, not the text.
      await pool.query(`UPDATE ${table} SET is_pinned = 1 WHERE id = ?`, [id]);
      const shown = async () => (await json(t.log)).messages.find(m => m.id === id);
      expect(await shown()).toMatchObject({ body: 'the last text', deleted_at: null });
      expect((await shown()).versions.map(v => v.body)).toEqual(['the first text', 'the second text']);

      expect((await call(a, 'DELETE', `/api/chat/messages/${id}?table=${table}`)).statusCode).toBe(200);
      const [live] = await pool.query(`SELECT id FROM ${table} WHERE id = ?`, [id]);
      expect(live).toHaveLength(0);
      expect(await shown()).toMatchObject({ body: 'the last text', deleted_at: expect.any(String) });
      expect((await shown()).versions.map(v => v.body)).toEqual(['the first text', 'the second text']);
      for (const who of [a, b]) {
        const mine = await call(who, 'GET', who === a || table === 'chat_group_messages' ? t.mine : `/api/chat/history/${a.user.id}`);
        expect(mine.statusCode).toBe(200);
        expect(mine.body).not.toContain('the last text');
        expect(mine.body).not.toContain('the first text');
      }
    }
    const hits = await search('the last text');
    expect(hits.map(h => h.mode).sort()).toEqual(['direct', 'group']);
    expect(hits.every(h => h.deleted_at)).toBe(true);
  });

  it('reading a message keeps no copy of it', async () => {
    const [[m]] = await pool.query("SELECT id FROM chat_messages WHERE body = 'dm 24'");
    await pool.query('UPDATE chat_messages SET read_at = NOW(), delivered_at = NOW() WHERE id = ?', [m.id]);
    expect(await history('chat_messages', m.id)).toEqual(['dm 24']);
  });

  it('pages past a deleted message', async () => {
    const [[m]] = await pool.query("SELECT id FROM npc_messages WHERE body = 'npc 15'");
    await pool.query('DELETE FROM npc_messages WHERE id = ?', [m.id]);
    const url = `npc/history?npc_id=${npcId}&user_id=${a.user.id}&limit=10`;
    const first = await json(url);
    expect(first.messages[0]).toMatchObject({ id: m.id, deleted_at: expect.any(String) });
    const older = await json(`${url}&before=${m.id}`);
    expect(older.messages.map(x => x.body)).toEqual([...Array(10).keys()].map(i => `npc ${i + 5}`));
  });

  it('lists an NPC thread whose every message was deleted, for the logs only', async () => {
    await pool.query("INSERT INTO npc_messages (npc_id, user_id, from_side, body) VALUES (?, ?, 'user', 'only one')", [npcId, c.user.id]);
    await pool.query('DELETE FROM npc_messages WHERE npc_id = ? AND user_id = ?', [npcId, c.user.id]);
    const users = async (q) => (await json(`npc-conversations/${npcId}${q}`)).conversations.map(c => [c.user_id, Number(c.unread_count)]);
    expect((await users('')).map(([id]) => id)).not.toContain(c.user.id);
    expect(await users('?deleted=1')).toContainEqual([c.user.id, 0]);
  });

  it('a deleted group is gone for its members and stays whole in the logs', async () => {
    const before = await json(`groups/${groupId}/history`);
    expect((await call(a, 'DELETE', `/api/chat/groups/${groupId}`)).statusCode).toBe(200);

    expect((await call(a, 'GET', '/api/chat/groups')).body).not.toContain('Cabal');
    const members = await call(a, 'GET', `/api/chat/groups/${groupId}/history`);
    expect(members.body).not.toContain('group 3');

    const { groups } = await json('groups');
    const g = groups.filter(x => x.id === groupId);
    expect(g).toHaveLength(1);
    expect(g[0]).toMatchObject({ name: 'Cabal', member_count: 2, deleted_at: expect.any(String) });
    const after = await json(`groups/${groupId}/history`);
    expect(after.messages.map(m => m.body)).toEqual(before.messages.map(m => m.body));
    expect(after.messages.every(m => m.deleted_at)).toBe(true);
    expect((await search('group 24'))[0]).toMatchObject({ group_id: groupId, group_name: 'Cabal' });
  });
});
