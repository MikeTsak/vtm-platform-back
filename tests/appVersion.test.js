// tests/appVersion.test.js — /api/health and the status page say which version
// and commit run (utils/appVersion.js, version.json from scripts/deploy.mjs).
const { setupTestDatabase, teardownTestDatabase } = require('./setup/testDb');
const fastify = require('fastify');
const appVersion = require('../utils/appVersion');

let app;
beforeAll(async () => {
  const pool = await setupTestDatabase();
  const pass = (req, reply, done) => done();
  app = fastify();
  app.register(require('../routes/system'), { pool, authRequired: pass, requireAdmin: pass });
  await app.ready();
});
afterAll(async () => {
  await app.close();
  await teardownTestDatabase();
});

it('health keeps the plain number (the deploy script compares it) and adds the commit', async () => {
  const body = (await app.inject({ url: '/api/health' })).json();
  expect(body.version).toMatch(/^\d+\.\d+\.\d+$/);
  expect(body).toMatchObject({ ok: true, version: appVersion.version, commit: appVersion.commit });
});

it('the status page shows both', async () => {
  const res = await app.inject({ url: '/', headers: { accept: 'text/html' } });
  expect(res.statusCode).toBe(200);
  expect(res.body).toContain(`Version: v${appVersion.label}`);
});
