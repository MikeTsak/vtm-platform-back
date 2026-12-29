// tests/activityStats.test.js: GET /api/activity/stats groups sessions by Athens
// day, and keeps each answer for 5 minutes, separately per player.
const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser, extractSessionCookie } = require('./setup/helpers');

let pool, app, admin, alice;

const login = async (u) => extractSessionCookie(await app.inject({
  method: 'POST', url: '/api/auth/login', payload: { email: u.email, password: u.password },
}));
const get = (query = '', cookie = admin.cookie) => app.inject({ method: 'GET', url: `/api/activity/stats${query}`, headers: { cookie } });
const session = (u, utc, seconds) => pool.query(
  'INSERT INTO user_sessions (user_id, session_start, last_active, duration_seconds) VALUES (?, FROM_UNIXTIME(?), FROM_UNIXTIME(?), ?)',
  [u.user.id, Date.parse(`${utc}Z`) / 1000, Date.parse(`${utc}Z`) / 1000, seconds],
);

beforeAll(async () => {
  pool = await setupTestDatabase();
  await truncateAll();
  await pool.query('DELETE FROM user_sessions');
  app = buildTestApp(pool);
  app.register(require('../routes/activity'), { prefix: '/api/activity' });
  await app.ready();
  [admin, alice] = [await registerUser(app), await registerUser(app)];
  await pool.query("UPDATE users SET role='admin' WHERE id=?", [admin.user.id]);
  admin.cookie = await login(admin);
  alice.cookie = await login(alice);
  // 23:30 UTC on 2 Oct is already the 3rd in Athens.
  await session(alice, '2026-10-02T23:30:00', 120);
  await session(admin, '2026-10-03T10:00:00', 60);
});

afterAll(async () => {
  vi.restoreAllMocks();
  await app.close();
  await teardownTestDatabase();
});

it('is admin only', async () => {
  expect((await get('', alice.cookie)).statusCode).toBe(403);
});

it('groups by Athens day and caches each view separately for 5 minutes', async () => {
  const both = [{ date: '2026-10-03', count: 3, activeUsers: 2, sessionCount: 2 }];
  expect((await get()).json()).toEqual(both);

  await session(alice, '2026-10-04T10:00:00', 60);
  expect((await get()).json()).toEqual(both); // still the cached answer
  // one player's view is its own entry, so it already has the new session
  expect((await get(`?userId=${alice.user.id}`)).json().map((d) => d.date)).toEqual(['2026-10-03', '2026-10-04']);

  const now = Date.now();
  vi.spyOn(Date, 'now').mockReturnValue(now + 5 * 60 * 1000 + 1);
  expect((await get()).json()).toHaveLength(2);
});
