// Κατάβαση στην Πάρνηθα through the API: closed on other days, one finish per run, three paid runs,
// the snow counts for the season board, its own board leaves hidden players and admins out (but not
// Θύμιος), and its badge is not even hinted at before it is earned.
const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser } = require('./setup/helpers');
const { setSetting } = require('../utils/settings');
const { buildSnowStats } = require('../services/snowStats');
const g = require('../services/snowGame');
const ski = require('../services/snowSki');

let pool, app, ann, ghost, kikos, admin;
const prevCache = process.env.SNOW_CACHE_MS;
const call = (u, method, url, payload) => app.inject({ method, url, payload, headers: { cookie: u.cookie } });
const today = () => g.athens(Date.now()).date;
const rowId = { };
// moves a started run back in time, as if they had been skiing that long
const age = async (id, ms) => pool.query("UPDATE snow_game SET stats = JSON_SET(stats, '$.ski_run.at', JSON_VALUE(stats, '$.ski_run.at') - ?) WHERE character_id = ?", [ms, id]);
const runOnce = async (u, id, report, ms = 120e3) => {
  const { run } = (await call(u, 'POST', '/api/snow/ski', { action: 'start' })).json();
  await age(id, ms);
  return { run, res: await call(u, 'POST', '/api/snow/ski', { action: 'finish', run, ...report }) };
};
const WIN = { m: 2100, gates: 4, score: 9000, rodia: 120, combo: 40 };

beforeAll(async () => {
  process.env.SNOW_CACHE_MS = '0';
  pool = await setupTestDatabase();
  await truncateAll();
  await pool.query('DELETE FROM snow_game');
  await pool.query('DELETE FROM snow_events');
  app = buildTestApp(pool);
  await app.ready();
  [ann, ghost, kikos, admin] = [await registerUser(app), await registerUser(app), await registerUser(app), await registerUser(app)];
  for (const [u, name, hidden] of [[ann, 'Ann', 0], [ghost, 'Ghost', 1]]) {
    const [r] = await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, ?, 'Toreador', '{}', ?)", [u.user.id, name, hidden]);
    rowId[name] = r.insertId;
  }
  await pool.query("UPDATE users SET role = 'admin' WHERE id IN (?, ?)", [kikos.user.id, admin.user.id]);
  await pool.query('UPDATE users SET display_name = ? WHERE id = ?', [g.THYMIOS.st, kikos.user.id]);
  require('../utils/tokenVersion').clearTokenVersionCache();
  await setSetting('snow_enabled', 'true');
});
afterAll(async () => {
  if (prevCache === undefined) delete process.env.SNOW_CACHE_MS; else process.env.SNOW_CACHE_MS = prevCache;
  await setSetting('snow_ski_days', ski.DEFAULT_DAYS);
  await setSetting('snow_enabled', 'false');
  await pool.query('DELETE FROM snow_game');
  await app.close();
  await teardownTestDatabase();
});

describe('/api/snow/ski', () => {
  it('is not there on any other day, and the admin list opens it', async () => {
    await call(admin, 'POST', '/api/admin/snow/ski-days', { days: ['2020-01-01'] });
    expect((await call(ann, 'GET', '/api/snow/me')).json().ski).toBeUndefined();
    expect((await call(ann, 'GET', '/api/snow/ski')).statusCode).toBe(404);
    expect((await call(ann, 'POST', '/api/snow/ski', { action: 'start' })).statusCode).toBe(404);
    expect((await call(ann, 'GET', '/api/snow/feed')).json().lines.join()).not.toContain('κατεβαίνει την Πάρνηθα πίσω');
    expect((await call(ann, 'POST', '/api/admin/snow/ski-days', { days: [today()] })).statusCode).toBe(403); // players cannot
    expect((await call(admin, 'POST', '/api/admin/snow/ski-days', { days: [today()] })).json().days).toEqual([today()]);
    expect((await call(ann, 'GET', '/api/snow/me')).json().ski).toEqual({ open: true });
    expect((await call(ann, 'GET', '/api/snow/ski')).json()).toMatchObject({ paid_left: 3, mine: { best: 0, score: 0, last: [] }, board: [], stop: 2027, seed: ski.seedFor(today()) });
    expect((await call(ann, 'GET', '/api/snow/feed')).json().lines.join()).toContain('κατεβαίνει την Πάρνηθα πίσω');
  });

  it('refuses a run the clock does not allow, then takes it once', async () => {
    const before = (await call(ann, 'GET', '/api/snow/me')).json();
    expect(before.achievements.some((a) => a.id === 'ski_beat')).toBe(false);
    const masked = before.achievements.filter((a) => a.name === '???').length;
    const { run, res: early } = await runOnce(ann, rowId.Ann, WIN, 10e3);
    expect(early.statusCode).toBe(400);
    await age(rowId.Ann, 110e3);
    const done = (await call(ann, 'POST', '/api/snow/ski', { action: 'finish', run, ...WIN })).json();
    expect(done.result).toMatchObject({ m: 2100, all_gates: true, beat: true, records: { best: true, score: true }, paid: true, minutes: 50, amount: 250 });
    expect(done.balance - before.balance).toBeCloseTo(250, 0);
    expect(done.total - before.total).toBeCloseTo(250, 0); // the season board too (user 12-31)
    expect(done.ski_info).toMatchObject({ paid_left: 2, mine: { best: 2100, score: 9000, rodia: 120, combo: 40, last: [{ m: 2100, score: 9000 }] } });
    expect((await call(ann, 'POST', '/api/snow/ski', { action: 'finish', run, ...WIN })).statusCode).toBe(409);
    // the badge: no row before, one after, and the masked ones did not change
    expect(done.achievements.find((a) => a.id === 'ski_beat')).toMatchObject({ earned: true });
    expect(done.achievements.filter((a) => a.name === '???')).toHaveLength(masked - done.fresh_achievements.filter((id) => id !== 'ski_beat').length);
  });

  it('pays three runs a day; the fourth only counts for the distance', async () => {
    for (const left of [1, 0]) expect((await runOnce(ann, rowId.Ann, { m: 1013.5, gates: 0 })).res.json()).toMatchObject({ result: { paid: true, records: {} }, ski_info: { paid_left: left } });
    const before = (await call(ann, 'GET', '/api/snow/me')).json();
    const fourth = (await runOnce(ann, rowId.Ann, { m: 2300, gates: 0 })).res.json();
    expect(fourth.result).toMatchObject({ paid: false, amount: 0, records: { best: true } });
    expect(fourth.total).toBeCloseTo(before.total, 0);
    expect(fourth.ski_info.mine).toMatchObject({ best: 2300, score: 9000 }); // each record on its own
  });

  it('the board has Θύμιος, not hidden players or other admins', async () => {
    await runOnce(ghost, rowId.Ghost, WIN);
    await runOnce(admin, -admin.user.id, WIN);
    await runOnce(kikos, g.THYMIOS.id, { m: 2200, gates: 0, score: 12000 });
    const { board } = (await call(ann, 'GET', '/api/snow/ski')).json();
    expect(board).toEqual([
      { name: 'Ann', best: 2300, score: 9000, me: true },
      { name: g.THYMIOS.name, best: 2200, score: 12000, me: false },
    ]);
    const section = (await buildSnowStats(pool, new Date(), { doors: [] })).sections.find((x) => x.id === 'ski');
    expect(JSON.stringify(section)).toContain(g.THYMIOS.name);
    expect(JSON.stringify(section)).not.toContain('Ghost');
    // nobody else hears about the badge
    expect(JSON.stringify((await call(kikos, 'GET', '/api/snow/feed')).json())).not.toMatch(/Ann found a secret|Πιο Χαλαρός/);
  });

  it('pays the score podium once, after the event has closed, and only first place gets the badge', async () => {
    const settings = require('../utils/settings');
    const pay = async (days) => { await setSetting('snow_ski_days', JSON.stringify(days)); return ski.payPodium(pool, settings); };
    expect(await pay([today()])).toBe('nothing due');
    const yesterday = g.athens(Date.now() - 26 * 3600e3).date;
    expect(await pay([yesterday])).toContain('2 prize(s)');
    expect(await pay([yesterday])).toBe('nothing due');
    const first = (await call(kikos, 'GET', '/api/snow/me')).json(), second = (await call(ann, 'GET', '/api/snow/me')).json();
    expect(first.ski_prize).toEqual({ place: 1, amount: 600 });
    expect(second.ski_prize).toEqual({ place: 2, amount: 300 });
    expect(first.achievements.some((a) => a.id === 'ski_champ' && a.earned)).toBe(true);
    expect(second.achievements.some((a) => a.id === 'ski_champ')).toBe(false);
    expect((await call(ann, 'GET', '/api/snow/me')).json().ski_prize).toBeUndefined();
    expect(JSON.stringify((await call(ghost, 'GET', '/api/snow/me')).json().ski_prize)).toBeUndefined();
    await setSetting(ski.PODIUM_LATCH, '');
  });

  // Names: the board, the podium and the stats must all say who it was, whatever the character is called.
  it('names every player on both boards: twins, odd letters, a rename, and a retired character still holding the save', async () => {
    await setSetting('snow_ski_days', JSON.stringify([today()]));
    const make = async (name) => { const u = await registerUser(app); const [r] = await pool.query("INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, ?, 'Toreador', '{}')", [u.user.id, name]); return { ...u, id: r.insertId, name }; };
    const odd = `Μαρία <b>"O'Neil"</b> Παπαδοπούλου-Χατζηγεωργίου του Αγίου`;
    const [one, two, strange, old] = [await make('Νίκος'), await make('Νίκος'), await make(odd), await make('Παλιός')];
    await runOnce(one, one.id, { m: 1500, gates: 0, score: 3000 });
    await runOnce(two, two.id, { m: 1400, gates: 0, score: 20000 });
    await runOnce(strange, strange.id, { m: 1300, gates: 0, score: 100 });
    await runOnce(old, old.id, { m: 1200, gates: 0, score: 15000 });
    const board = async (u) => (await call(u, 'GET', '/api/snow/ski')).json().board;
    // two of the same name are two rows, and each knows which one is theirs
    expect((await board(one)).filter((b) => b.name === 'Νίκος')).toEqual([{ name: 'Νίκος', best: 1500, score: 3000, me: true }, { name: 'Νίκος', best: 1400, score: 20000, me: false }]);
    expect((await board(two)).filter((b) => b.me)).toEqual([{ name: 'Νίκος', best: 1400, score: 20000, me: true }]);
    expect((await board(strange)).find((b) => b.me).name).toBe(odd);
    // a new name shows at once
    await pool.query("UPDATE characters SET name = 'Νίκος ο Β' WHERE id = ?", [two.id]);
    expect((await board(one)).map((b) => b.name)).toContain('Νίκος ο Β');
    // their character dies and they roll a new one: the save goes on under the name that earned it, once
    await pool.query('UPDATE characters SET user_id = NULL, retired_user_id = ? WHERE id = ?', [old.user.id, old.id]);
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, 'Καινούργιος', 'Toreador', '{}')", [old.user.id]);
    require('../utils/tokenVersion').clearTokenVersionCache();
    await runOnce(old, old.id, { m: 1250, gates: 0, score: 16000 });
    const now = await board(old);
    expect(now.filter((b) => b.me)).toEqual([{ name: 'Παλιός', best: 1250, score: 16000, me: true }]);
    expect(now.some((b) => b.name === 'Καινούργιος')).toBe(false);
    // every row has a name, and the prizes go to the three the score board shows
    expect(now.every((b) => typeof b.name === 'string' && b.name && Number.isInteger(b.best) && Number.isInteger(b.score))).toBe(true);
    const top = [...now].sort((a, b) => b.score - a.score).slice(0, 3).map((b) => b.name);
    expect(top).toEqual(['Νίκος ο Β', 'Παλιός', g.THYMIOS.name]);
    await setSetting('snow_ski_days', JSON.stringify([g.athens(Date.now() - 26 * 3600e3).date]));
    expect(await ski.payPodium(pool, require('../utils/settings'))).toContain('3 prize(s)');
    for (const [u, place] of [[two, 1], [old, 2], [kikos, 3]]) expect((await call(u, 'GET', '/api/snow/me')).json().ski_prize).toMatchObject({ place });
    expect((await call(one, 'GET', '/api/snow/me')).json().ski_prize).toBeUndefined();
    const { sections } = await buildSnowStats(pool, new Date(), { doors: [] });
    for (const name of ['Νίκος ο Β', 'Παλιός', g.THYMIOS.name]) expect(JSON.stringify(sections.find((x) => x.id === 'ski'))).toContain(name);
    await setSetting(ski.PODIUM_LATCH, '');
  });

  // The night itself: nobody saved a day, the clock alone opens and closes it.
  it('opens by itself at 00:00 Athens on 1 January with nothing saved, and a run may cross midnight', async () => {
    await pool.query("DELETE FROM app_settings WHERE setting_key = 'snow_ski_days'");
    require('../utils/settings').clearSettingCache();
    vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-12-31T21:59:00Z') });
    try {
      expect((await call(kikos, 'GET', '/api/snow/me')).json().ski).toBeUndefined();
      expect((await call(kikos, 'GET', '/api/snow/ski')).statusCode).toBe(404);
      expect((await call(kikos, 'POST', '/api/snow/ski', { action: 'start' })).statusCode).toBe(404);
      const ski1 = async (startAt, endAt) => {
        vi.setSystemTime(new Date(startAt));
        const { run } = (await call(kikos, 'POST', '/api/snow/ski', { action: 'start' })).json();
        vi.setSystemTime(new Date(endAt));
        return (await call(kikos, 'POST', '/api/snow/ski', { action: 'finish', run, ...WIN })).json();
      };
      const first = await ski1('2026-12-31T22:00:01Z', '2026-12-31T22:02:01Z');
      expect(first.ski).toEqual({ open: true });
      expect(first.result).toMatchObject({ paid: true, beat: true });
      expect((await call(kikos, 'GET', '/api/snow/ski')).json().seed).toBe(ski.seedFor('2027-01-01'));
      const late = await ski1('2027-01-01T21:59:00Z', '2027-01-01T22:01:00Z');
      expect(late.result).toMatchObject({ paid: true });
      expect(late.ski).toBeUndefined();
      expect((await call(kikos, 'POST', '/api/snow/ski', { action: 'start' })).statusCode).toBe(404);
    } finally { vi.useRealTimers(); }
  });
});
