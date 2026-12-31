// tests/backupRoundTrip.test.js — a dump restored elsewhere must hold the same instants (2026-12-31: TIMESTAMPs were
// written in Athens time under a +00:00 header, so every restore moved them 2-3 h). Uses its own scratch databases.
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const { spawnSync } = require('child_process');
const mysql = require('mysql2/promise');

const SRC = `vtm_tz_src_${process.pid}`;
const DST = `vtm_tz_dst_${process.pid}`;
const { DB_HOST: host, DB_PORT: port, DB_USER: user, DB_PASS: password } = process.env;
const saved = { DB_NAME: process.env.DB_NAME, BACKUP_DIR: process.env.BACKUP_DIR, BACKUP_RETENTION_DAYS: process.env.BACKUP_RETENTION_DAYS };
let conn;
let dir;
let sql;

beforeAll(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vtm-backup-'));
  conn = await mysql.createConnection({ host, port, user, password, dateStrings: true });
  await conn.query("SET time_zone = '+00:00'"); // the only way to insert both 03:30s of the autumn night
  await conn.query(`CREATE DATABASE ${SRC}`);
  await conn.query(`CREATE DATABASE ${DST}`);
  const cols = 'id INT PRIMARY KEY, ts TIMESTAMP NULL, ts6 TIMESTAMP(6) NULL, dt DATETIME NULL, dt3 DATETIME(3) NULL, d DATE NULL';
  await conn.query(`CREATE TABLE ${SRC}.plain (${cols})`);
  await conn.query(`CREATE TABLE ${SRC}.hist (${cols}) WITH SYSTEM VERSIONING`);
  for (const t of ['plain', 'hist']) {
    await conn.query(`INSERT INTO ${SRC}.${t} VALUES
      (1, '2026-01-15 12:00:00', '2026-01-15 12:00:00.123456', '2026-01-15 12:00:00', '2026-01-15 12:00:00.789', '2026-01-15'),
      (2, '2026-07-15 22:30:00', '2026-07-15 22:30:00.000001', '2026-07-15 22:30:00', '2026-07-15 22:30:00.001', '2026-07-15'),
      (3, '2026-10-25 00:30:00', '2026-10-25 00:30:00.5', '2026-10-25 03:30:00', '2026-10-25 03:30:00.5', '2026-10-25'),
      (4, '2026-10-25 01:30:00', '2026-10-25 01:30:00.5', '2026-10-25 04:30:00', '2026-10-25 04:30:00.5', '2026-10-25'),
      (5, '2026-03-29 01:30:00', '2026-03-29 03:30:00.5', '2026-03-29 03:30:00', '2026-03-29 03:30:00.5', '2026-03-29'),
      (6, NULL, NULL, NULL, NULL, NULL)`);
  }
  await conn.query(`UPDATE ${SRC}.hist SET ts = '2026-08-01 10:00:00' WHERE id = 1`);

  Object.assign(process.env, { DB_NAME: SRC, BACKUP_DIR: dir, BACKUP_RETENTION_DAYS: '0' });
  const { file } = await require('../scripts/backup-db').backup({ quiet: true });
  sql = zlib.gunzipSync(fs.readFileSync(file));

  const [[{ basedir }]] = await conn.query('SELECT @@basedir AS basedir');
  const bin = ['mariadb.exe', 'mysql.exe', 'mariadb', 'mysql'].map((b) => path.join(basedir, 'bin', b)).find((p) => fs.existsSync(p));
  const r = spawnSync(bin, ['-h', host, '-P', String(port || 3306), '-u', user, '--default-character-set=utf8mb4', DST],
    { input: sql, env: { ...process.env, MYSQL_PWD: password } });
  if (r.status !== 0) throw new Error(`restore failed: ${r.error || r.stderr}`);
});

afterAll(async () => {
  for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  if (conn) {
    await conn.query(`DROP DATABASE IF EXISTS ${SRC}`);
    await conn.query(`DROP DATABASE IF EXISTS ${DST}`);
    await conn.end();
  }
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

const read = async (db, table) => (await conn.query(
  `SELECT id, UNIX_TIMESTAMP(ts) ts, UNIX_TIMESTAMP(ts6) ts6, dt, dt3, d
   ${table === 'hist' ? ', UNIX_TIMESTAMP(row_start) rs, UNIX_TIMESTAMP(row_end) re' : ''}
   FROM ${db}.${table} ${table === 'hist' ? 'FOR SYSTEM_TIME ALL ORDER BY id, row_start' : 'ORDER BY id'}`))[0];

test.each([['plain', 6], ['hist', 7]])('%s: every value is the same after dump and restore', async (table, rows) => {
  const before = await read(SRC, table);
  expect(before).toHaveLength(rows);
  expect(await read(DST, table)).toEqual(before);
});

test('the header says the timestamps are UTC (scripts/db-staging.mjs warns without this line)', () => {
  expect(sql.toString('utf8', 0, 2000)).toMatch(/^-- timestamps: UTC$/m);
});
