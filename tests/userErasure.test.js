// tests/userErasure.test.js — erasing a player on request (services/userErasure.js,
// migration 0108): other players see "[meta: removed after request from user]" for
// everything the player wrote and no character name in chat; the court roster
// keeps the name; admins still read every original; the real identity is gone.
const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser, extractSessionCookie } = require('./setup/helpers');
const { REMOVED } = require('../services/userErasure');

let pool, app, player, other, admin, charId, archiveId, groupId;

const req = (who, method, url, payload) => app.inject({ method, url, payload, headers: { cookie: who.cookie } });

beforeAll(async () => {
  pool = await setupTestDatabase();
  await truncateAll();
  app = buildTestApp(pool);
  await app.ready();
  player = await registerUser(app, { displayName: 'Real Name Nikos' });
  other = await registerUser(app);
  admin = await registerUser(app);
  await pool.query("UPDATE users SET role='admin' WHERE id=?", [admin.user.id]);
  const login = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: admin.email, password: admin.password } });
  admin.cookie = extractSessionCookie(login);

  const [c] = await pool.query("INSERT INTO characters (user_id, name, clan, xp, is_deceased) VALUES (?, 'Marcus', 'Ventrue', 50, 1)", [player.user.id]);
  charId = c.insertId;
  await pool.query("INSERT INTO characters (user_id, name, clan, xp) VALUES (?, 'Livia', 'Brujah', 50)", [other.user.id]);
  await pool.query("UPDATE users SET discord_id='12345', avatar_url='https://cdn.test/face.webp' WHERE id=?", [player.user.id]);
  await pool.query("INSERT INTO chat_messages (sender_id, recipient_id, body) VALUES (?, ?, 'the secret plan'), (?, ?, 'Livia answers')",
    [player.user.id, other.user.id, other.user.id, player.user.id]);
  const [g] = await pool.query("INSERT INTO chat_groups (name, created_by) VALUES ('Cabal', ?)", [other.user.id]);
  groupId = g.insertId;
  await pool.query('INSERT INTO chat_group_members (group_id, user_id) VALUES (?, ?), (?, ?)', [groupId, player.user.id, groupId, other.user.id]);
  await pool.query("INSERT INTO chat_group_messages (group_id, sender_id, body) VALUES (?, ?, 'group whisper')", [groupId, player.user.id]);
  await pool.query("INSERT INTO rumors (author_id, title, body) VALUES (?, 'Rumor title', 'rumor body')", [player.user.id]);
  // Livia forwarded his DM into the group; he wrote in a domain's codex and held a division.
  await pool.query("INSERT INTO chat_group_messages (group_id, sender_id, body, forwarded_from) VALUES (?, ?, 'the secret plan', 'Marcus')", [groupId, other.user.id]);
  await pool.query('DELETE FROM domain_codex_entries WHERE division = 9901'); // survives truncateAll
  await pool.query("INSERT INTO domain_codex_entries (division, user_id, character_id, text) VALUES (9901, ?, ?, 'codex note')", [player.user.id, charId]);
  await pool.query('DELETE FROM domain_claims WHERE division = 9901');
  await pool.query("INSERT INTO domain_claims (division, owner_character_id, owner_name, color) VALUES (9901, ?, 'Marcus', '#aa0000')", [charId]);
});

afterAll(async () => {
  await app.close();
  await teardownTestDatabase();
});

describe('POST /api/admin/users/:id/erase', () => {
  it('needs an admin and the exact email', async () => {
    expect((await req(other, 'POST', `/api/admin/users/${player.user.id}/erase`, { confirm_email: player.email })).statusCode).toBe(403);
    expect((await req(admin, 'POST', `/api/admin/users/${player.user.id}/erase`, { confirm_email: 'wrong@x.test' })).statusCode).toBe(400);
    expect((await req(admin, 'POST', `/api/admin/users/${admin.user.id}/erase`, { confirm_email: admin.email })).statusCode).toBe(400);
  });

  it('erases the player', async () => {
    const res = await req(admin, 'POST', `/api/admin/users/${player.user.id}/erase`, { confirm_email: player.email });
    expect(res.statusCode).toBe(200);
    [[{ id: archiveId }]] = await pool.query('SELECT id FROM users WHERE archived_character_id = ?', [charId]);
    // A second run is refused, not repeated.
    const again = await req(admin, 'POST', `/api/admin/users/${player.user.id}/erase`, { confirm_email: `erased-${player.user.id}@erased.invalid` });
    expect(again.statusCode).toBe(409);
  });

  it('shows other players the placeholder, never the text; chat keeps the character in play by name', async () => {
    const dm = await req(other, 'GET', `/api/chat/history/${archiveId}`);
    expect(dm.statusCode).toBe(200);
    expect(dm.body).toContain(REMOVED);
    expect(dm.body).toContain('Livia answers'); // the other side of the thread is theirs
    expect(dm.body).not.toContain('the secret plan');

    const group = await req(other, 'GET', `/api/chat/groups/${groupId}/history`);
    expect(group.body).not.toContain('group whisper');
    expect(group.body).not.toContain('the secret plan'); // Livia's forwarded copy
    const groupMsgs = JSON.parse(group.body).messages;
    expect(groupMsgs.find((m) => m.sender_id === archiveId)).toMatchObject({ char_name: 'Marcus', body: REMOVED });
    expect(groupMsgs.some((m) => m.forwarded_from === 'Marcus')).toBe(false); // the copy's label goes with its text

    // Marcus died before the erasure: a past contact by its fate, still under its name.
    const contacts = JSON.parse((await req(other, 'GET', '/api/chat/users')).body).users;
    expect(contacts.find((u) => u.id === archiveId)).toMatchObject({ char_name: 'Marcus', is_archived: false, is_deceased: true, is_active: false });

    const [[rumor]] = await pool.query('SELECT title, body FROM rumors WHERE author_id = ?', [player.user.id]);
    expect(rumor).toEqual({ title: REMOVED, body: REMOVED });
    const [[codex]] = await pool.query('SELECT text, character_id FROM domain_codex_entries WHERE division = 9901');
    expect(codex).toEqual({ text: REMOVED, character_id: null });
    const [[claim]] = await pool.query('SELECT owner_name, previous_owner_name FROM domain_claims WHERE division = 9901');
    expect(claim).toEqual({ owner_name: null, previous_owner_name: REMOVED });
  });

  it('keeps the name in the court hierarchy and every original for admins', async () => {
    const roster = await req(other, 'GET', '/api/camarilla/roster');
    expect(roster.body).toContain('Marcus');

    const erased = await req(admin, 'GET', `/api/admin/users/${player.user.id}/erased-content`);
    const originals = JSON.parse(erased.body).items.map((i) => i.original);
    expect(originals).toEqual(expect.arrayContaining(['the secret plan', 'group whisper', 'Rumor title', 'rumor body', 'codex note', 'Marcus']));

    // The chat logs Storytellers read show the original text and the character, in place.
    const all = JSON.parse((await req(admin, 'GET', '/api/admin/chat/all')).body).messages;
    expect(all.find((m) => m.body === 'the secret plan')).toMatchObject({ sender_char_name: 'Marcus' });
    const group = JSON.parse((await req(admin, 'GET', `/api/admin/chat/groups/${groupId}/history`)).body).messages;
    expect(group.map((m) => m.body)).toEqual(expect.arrayContaining(['group whisper', 'the secret plan']));
    expect(group.find((m) => m.body === 'group whisper')).toMatchObject({ char_name: 'Marcus' });
  });

  it('removes the real identity and every way back in', async () => {
    const [[u]] = await pool.query('SELECT email, display_name, discord_id, avatar_url, password_hash, erased_at FROM users WHERE id = ?', [player.user.id]);
    expect(u).toMatchObject({ email: `erased-${player.user.id}@erased.invalid`, display_name: REMOVED, discord_id: null, avatar_url: null, password_hash: '!' });
    expect(u.erased_at).not.toBeNull();
    const [[{ n }]] = await pool.query(
      'SELECT COUNT(*) AS n FROM user_change_log WHERE old_email = ? OR new_email = ? OR old_display_name = ?', [player.email, player.email, 'Real Name Nikos']
    );
    expect(n).toBe(0);

    expect((await req(player, 'GET', '/api/auth/me')).statusCode).toBe(401);
    const login = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: player.email, password: player.password } });
    expect(login.statusCode).not.toBe(200);
  });
});
