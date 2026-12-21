// tests/userExport.test.js — GDPR personal data export must query existing columns across user/character/downtime/premonition tables.
const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser, extractSessionCookie } = require('./setup/helpers');

let pool, app;

beforeAll(async () => {
  pool = await setupTestDatabase();
  await truncateAll();
  app = buildTestApp(pool);
  await app.ready();
});

afterAll(async () => {
  await app?.close();
  await teardownTestDatabase();
});

describe('GET /api/users/me/export', () => {
  it('returns the caller user, active and retired characters, downtimes, and premonitions without SQL errors', async () => {
    const player = await registerUser(app);
    const other = await registerUser(app);

    const [activeChar] = await pool.query(
      "INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, 'Active Kid', 'Toreador', ?)",
      [player.user.id, JSON.stringify({ attributes: { Charisma: 3 } })]
    );
    await pool.query(
      "INSERT INTO characters (user_id, retired_user_id, retired_at, name, clan, sheet) VALUES (NULL, ?, NOW(), 'Retired Elder', 'Brujah', ?)",
      [player.user.id, JSON.stringify({ attributes: { Strength: 4 } })]
    );
    await pool.query(
      "INSERT INTO downtimes (character_id, title, body, status) VALUES (?, 'Test Action', 'Scouting the port', 'pending')",
      [activeChar.insertId]
    );
    const [prem] = await pool.query(
      "INSERT INTO premonitions (sender_id, content_type, content_text) VALUES (?, 'text', 'Blood moon rising')",
      [other.user.id]
    );
    await pool.query(
      'INSERT INTO premonition_recipients (premonition_id, user_id) VALUES (?, ?)',
      [prem.insertId, player.user.id]
    );

    const res = await app.inject({
      method: 'GET',
      url: '/api/users/me/export',
      headers: { cookie: player.cookie },
    });
    expect(res.statusCode).toBe(200);

    const data = JSON.parse(res.body);
    expect(data.user.id).toBe(player.user.id);
    expect(data.characters.map((c) => c.name).sort()).toEqual(['Active Kid', 'Retired Elder']);
    expect(data.downtimes).toHaveLength(1);
    expect(data.downtimes[0].title).toBe('Test Action');
    expect(data.premonitions_received).toHaveLength(1);
    expect(data.premonitions_received[0].content_text).toBe('Blood moon rising');
  });

  it('rejects unauthenticated callers', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/users/me/export' });
    expect(res.statusCode).toBe(401);
  });

  // services/userExport.js: every section runs, comms come along from a retired
  // character's archive account, queued Storyteller replies stay out, and the
  // admin button gets the same document.
  it('exports comms and writing, the same for the player and the admin button', async () => {
    const p = await registerUser(app);
    const friend = await registerUser(app);
    const admin = await registerUser(app);
    await pool.query("UPDATE users SET role='admin' WHERE id=?", [admin.user.id]);
    const login = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: admin.email, password: admin.password } });
    admin.cookie = extractSessionCookie(login);

    const [old] = await pool.query("INSERT INTO characters (user_id, retired_user_id, retired_at, name, clan) VALUES (NULL, ?, NOW(), 'Old Self', 'Nosferatu')", [p.user.id]);
    const [arch] = await pool.query("INSERT INTO users (email, display_name, password_hash, archived_character_id) VALUES (?, 'Old Self', '!', ?)",
      [`archived-character-${old.insertId}@archive.invalid`, old.insertId]);
    await pool.query("INSERT INTO characters (user_id, name, clan) VALUES (?, 'New Self', 'Toreador')", [p.user.id]);
    await pool.query("INSERT INTO chat_messages (sender_id, recipient_id, body) VALUES (?, ?, 'old dm'), (?, ?, 'new dm')",
      [arch.insertId, friend.user.id, p.user.id, friend.user.id]);
    const [g] = await pool.query("INSERT INTO chat_groups (name, created_by) VALUES ('Cabal', ?)", [p.user.id]);
    await pool.query("INSERT INTO chat_group_messages (group_id, sender_id, body) VALUES (?, ?, 'group line')", [g.insertId, p.user.id]);
    const [n] = await pool.query("INSERT INTO npcs (name, clan, xp) VALUES ('Sire', 'Ventrue', 0)");
    await pool.query("INSERT INTO npc_messages (npc_id, user_id, from_side, body, status) VALUES (?, ?, 'user', 'to the sire', 'sent'), (?, ?, 'npc', 'not yet released', 'queued')",
      [n.insertId, p.user.id, n.insertId, p.user.id]);
    await pool.query("INSERT INTO rumors (author_id, title, body) VALUES (?, 'whisper', 'rumor text')", [p.user.id]);

    const mine = JSON.parse((await app.inject({ method: 'GET', url: '/api/users/me/export', headers: { cookie: p.cookie } })).body);
    expect(mine.characters.map((c) => c.name).sort()).toEqual(['New Self', 'Old Self']);
    expect(mine.direct_messages.map((m) => m.body).sort()).toEqual(['new dm', 'old dm']);
    expect(mine.direct_messages[0]).toMatchObject({ direction: 'sent' });
    expect(mine.group_messages_sent[0]).toMatchObject({ group_name: 'Cabal', body: 'group line' });
    expect(mine.npc_messages.map((m) => m.body)).toEqual(['to the sire']);
    expect(mine.rumors_written[0].body).toBe('rumor text');
    expect(mine.erased_content).toBeUndefined();

    expect((await app.inject({ method: 'GET', url: `/api/admin/users/${p.user.id}/export`, headers: { cookie: p.cookie } })).statusCode).toBe(403);
    const res = await app.inject({ method: 'GET', url: `/api/admin/users/${p.user.id}/export`, headers: { cookie: admin.cookie } });
    expect(res.statusCode).toBe(200);
    const theirs = JSON.parse(res.body);
    expect(theirs.direct_messages).toHaveLength(2);
    expect(theirs.erased_content).toEqual([]);
  });
});
