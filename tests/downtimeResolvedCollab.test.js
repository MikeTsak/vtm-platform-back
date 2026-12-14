// tests/downtimeResolvedCollab.test.js — "Mike & Kikos" together as a downtime resolver
const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser } = require('./setup/helpers');

let pool, app, admin, downtimeId;
const patch = async (payload) => {
  const res = await app.inject({ method: 'PATCH', url: `/api/admin/downtimes/${downtimeId}`, headers: { cookie: admin.cookie }, payload });
  expect(res.statusCode).toBe(200);
  return JSON.parse(res.body).downtime;
};

beforeAll(async () => {
  pool = await setupTestDatabase();
  await truncateAll();
  app = buildTestApp(pool);
  await app.ready();
  const player = await registerUser(app, { displayName: 'Player One' });
  admin = await registerUser(app, { displayName: 'Storyteller Boss' });
  // the route credits a collab to Mike, who is user 3 (routes/downtimes.js MIKE_ID)
  const mike = await registerUser(app, { displayName: 'Mike' });
  if (mike.user.id !== 3) await pool.query('UPDATE users SET id = 3 WHERE id = ?', [mike.user.id]);
  await pool.query("UPDATE users SET role='admin' WHERE id=?", [admin.user.id]);
  const login = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: admin.email, password: admin.password } });
  admin.cookie = login.cookies.map(c => `${c.name}=${c.value}`).join('; ');
  const [c] = await pool.query("INSERT INTO characters (user_id, name, clan, xp) VALUES (?, 'Vlad', 'Brujah', 0)", [player.user.id]);
  const [d] = await pool.query("INSERT INTO downtimes (character_id, title, body, status, feeding_type) VALUES (?, 'Act', 'b', 'submitted', 'Alleycat')", [c.insertId]);
  downtimeId = d.insertId;
});

afterAll(async () => {
  await app.close();
  await teardownTestDatabase();
});

test('collab resolver is named Mike & Kikos and cleared by a single resolver or a reopen', async () => {
  let dt = await patch({ status: 'resolved', resolved_collab: true });
  expect(dt.resolved_collab).toBe(1);
  expect(dt.resolved_by_name).toBe('Mike & Kikos');

  dt = await patch({ resolved_by: admin.user.id });
  expect(dt.resolved_collab).toBe(0);
  expect(dt.resolved_by_name).not.toBe('Mike & Kikos');

  await patch({ resolved_collab: true });
  dt = await patch({ status: 'submitted' });
  expect(dt.resolved_collab).toBe(0);
});
