// back/tests/rumorDelete.test.js — only an admin may delete a rumor (user, 12-21): a court user may not.
const { setupTestDatabase, getTestPool, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser } = require('./setup/helpers');
const { authRequired, requireAdmin } = require('../authMiddleware.fastify');

let pool, app, court, admin;
const del = (who, id) => app.inject({ method: 'DELETE', url: `/api/rumors/${id}`, headers: { cookie: who.cookie } });
const login = async (u) => {
  const r = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: u.email, password: u.password } });
  u.cookie = r.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
};

beforeAll(async () => {
  await setupTestDatabase();
  pool = getTestPool();
  await truncateAll();
  app = buildTestApp(pool);
  app.register(require('../routes/rumors'), { pool, log: { info() {}, warn() {}, error() {}, debug() {} }, authRequired, requireAdmin, broadcastNtfyAlert() {} });
  await app.ready();
  court = await registerUser(app, { displayName: 'Harpy' });
  admin = await registerUser(app, { displayName: 'Storyteller' });
  await pool.query("UPDATE users SET role='courtuser' WHERE id=?", [court.user.id]);
  await pool.query("UPDATE users SET role='admin' WHERE id=?", [admin.user.id]);
  await login(court); await login(admin); // the role is read live, but a fresh login keeps the cookies honest
});
afterAll(async () => { if (app) await app.close(); });

describe('deleting a rumor', () => {
  it('is admin only: a court user gets 403 and the rumor stays', async () => {
    const [{ insertId }] = await pool.query("INSERT INTO rumors (author_id, title, body) VALUES (?, 'Psst', 'Overheard at the Elysium')", [court.user.id]);
    expect((await del(court, insertId)).statusCode).toBe(403);
    expect((await pool.query('SELECT id FROM rumors WHERE id=?', [insertId]))[0]).toHaveLength(1);
    expect((await del(admin, insertId)).statusCode).toBe(200);
    expect((await pool.query('SELECT id FROM rumors WHERE id=?', [insertId]))[0]).toHaveLength(0);
  });
});
