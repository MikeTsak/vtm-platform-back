// tests/premonitionList.test.js: GET /api/admin/premonitions checks its images on
// the image host ten at a time, and every row still gets its own right URL.
const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser, extractSessionCookie } = require('./setup/helpers');

let pool, app, cookie, media;
const cdn = (i) => `https://cdn.test/${i}.png`;

beforeAll(async () => {
  pool = await setupTestDatabase();
  await truncateAll();
  await pool.query('DELETE FROM premonitions');
  app = buildTestApp(pool);
  await app.ready();
  const admin = await registerUser(app);
  await pool.query("UPDATE users SET role='admin' WHERE id=?", [admin.user.id]);
  cookie = extractSessionCookie(await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: admin.email, password: admin.password } }));
  media = [];
  for (let i = 0; i < 25; i++) {
    const [m] = await pool.query("INSERT INTO premonition_media (mime, size, data, data_url) VALUES ('image/png', 3, 'abc', ?)", [cdn(i)]);
    media.push(`/api/premonitions/media/${m.insertId}`);
    await pool.query("INSERT INTO premonitions (sender_id, content_type, content_url) VALUES (?, 'image', ?)", [admin.user.id, media[i]]);
  }
});

afterAll(async () => {
  vi.unstubAllGlobals();
  await app.close();
  await teardownTestDatabase();
});

it('checks at most ten at once and falls back per image', async () => {
  let open = 0, most = 0;
  vi.stubGlobal('fetch', async (url) => {
    most = Math.max(most, ++open);
    await new Promise((r) => setTimeout(r, 20));
    open--;
    return { status: url === cdn(7) ? 404 : 200 }; // one image is gone from the host
  });
  const res = await app.inject({ method: 'GET', url: '/api/admin/premonitions', headers: { cookie } });
  expect(res.statusCode).toBe(200);
  expect(most).toBe(10);
  const urls = res.json().premonitions.map((p) => p.content_url).sort();
  expect(urls).toEqual(media.map((own, i) => (i === 7 ? own : cdn(i))).sort());
  expect(Object.keys(res.json().premonitions[0])).not.toContain('cdn_url');
});
