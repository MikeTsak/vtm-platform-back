// tests/idempotencyPurge.test.js — the idempotency cache must not grow without bound again.
// 2026-12-16: every snow click stored a ~16 KB response for 48 h; idempotency_keys reached 7 GB and stalled the backup.
const { setupTestDatabase, teardownTestDatabase } = require('./setup/testDb');

let pool;
beforeAll(async () => { pool = await setupTestDatabase(); });
afterAll(async () => { await pool.query('DELETE FROM idempotency_keys'); await teardownTestDatabase(); });

const put = (key, path, hoursOld) => pool.query(
  `INSERT INTO idempotency_keys (idempotency_key, user_id, request_path, request_method, response_code, response_body, created_at)
   VALUES (?, 1, ?, 'POST', 200, '{}', NOW() - INTERVAL ? HOUR)`, [key, path, hoursOld]);

test('hot snow rows live one hour, everything else 48 hours', async () => {
  const { purgeOldIdempotencyKeys } = require('../utils/idempotency');
  await pool.query('DELETE FROM idempotency_keys');
  await put('snow-old', '/api/snow/click', 2);   // past an hour: purged
  await put('snow-new', '/api/snow/click', 0);   // a retry may still come: kept
  await put('dt-recent', '/api/downtimes', 2);   // real actions keep the full window
  await put('dt-ancient', '/api/downtimes', 60); // past 48 h: purged
  await purgeOldIdempotencyKeys();
  const [rows] = await pool.query('SELECT idempotency_key k FROM idempotency_keys ORDER BY k');
  expect(rows.map((r) => r.k)).toEqual(['dt-recent', 'snow-new']);
});

test('the backup never dumps the rows of the retry cache', () => {
  const src = require('fs').readFileSync(require('path').join(__dirname, '../scripts/backup-db.js'), 'utf8');
  expect(src).toMatch(/skipData = new Set\(.*'idempotency_keys'/);
});
