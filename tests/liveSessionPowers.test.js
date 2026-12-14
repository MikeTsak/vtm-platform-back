// tests/liveSessionPowers.test.js — running discipline powers live on the server:
// they survive a reload, the ST's metadata writes can't wipe them, other players can't see them.
const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser, extractSessionCookie } = require('./setup/helpers');

let pool;
let app;

beforeAll(async () => {
  pool = await setupTestDatabase();
  await truncateAll();
  app = buildTestApp(pool);
  await app.ready();
});

afterAll(async () => {
  await app.close();
  await teardownTestDatabase();
});

async function player(name) {
  const p = await registerUser(app);
  const [r] = await pool.query('INSERT INTO characters (user_id, name, clan, xp, sheet) VALUES (?, ?, ?, 0, ?)',
    [p.user.id, name, 'Brujah', JSON.stringify({ hunger: 1 })]);
  return { ...p, id: r.insertId };
}

async function storyteller() {
  const a = await registerUser(app);
  await pool.query("UPDATE users SET role='admin' WHERE id=?", [a.user.id]);
  const res = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: a.email, password: a.password } });
  return { ...a, cookie: extractSessionCookie(res) };
}

const call = (who, method, url, payload) => app.inject({ method, url, headers: { cookie: who.cookie }, payload });

describe('live session running powers', () => {
  it('persists, survives ST metadata writes, stays private', async () => {
    const st = await storyteller();
    const alice = await player('Alice');
    const bob = await player('Bob');
    const code = `W${Date.now().toString(36).slice(-7)}`;
    const [s] = await pool.query('INSERT INTO live_sessions (session_code, name, admin_id, status, metadata) VALUES (?, ?, ?, ?, ?)',
      [code, 'Night', st.user.id, 'active', JSON.stringify({ scene: 'Elysium' })]);
    for (const p of [alice, bob]) {
      await pool.query('INSERT INTO live_session_participants (session_id, user_id, character_id) VALUES (?, ?, ?)', [s.insertId, p.user.id, p.id]);
    }
    const url = `/api/live-session/${code}/powers`;
    const power = { characterId: alice.id, powerId: 'awe', discipline: 'Presence', name: 'Awe', level: 1, active: true };

    // Activate; a fresh read (a reload) still has it.
    expect((await call(alice, 'POST', url, power)).statusCode).toBe(200);
    expect(JSON.parse((await call(alice, 'GET', `/api/live-session/${code}`)).body).session.metadata.runningPowers[alice.id]).toHaveLength(1);

    // The ST saves the metadata from a stale copy (no runningPowers): the powers survive.
    await call(st, 'PATCH', `/api/live-session/${code}/metadata`, { metadata: { scene: 'Rooftop' } });
    const full = JSON.parse((await call(st, 'GET', `/api/live-session/${code}`)).body).session;
    expect(full.metadata.scene).toBe('Rooftop');
    expect(full.metadata.runningPowers[alice.id][0].name).toBe('Awe');

    // Bob sees nothing of Alice's, and can't toggle her character.
    expect(JSON.parse((await call(bob, 'GET', `/api/live-session/${code}`)).body).session.metadata.runningPowers).toEqual({});
    expect((await call(bob, 'POST', url, power)).statusCode).toBe(403);

    // Deactivate removes it.
    const off = JSON.parse((await call(alice, 'POST', url, { ...power, active: false })).body);
    expect(off.powers).toEqual([]);
  });
});
