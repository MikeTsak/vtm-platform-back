// tests/snowGrass.test.js — 25 December: the snow game is closed, only grass can be collected,
// the snow save is untouched, and the market's Christmas payout still happens.
const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser } = require('./setup/helpers');
const { setSetting } = require('../utils/settings');
const g = require('../services/snowGame');
const { buildSnowStats } = require('../services/snowStats');

describe('grassDay', () => {
  it('runs from 00:05 on the 25th to 00:05 on the 26th, Athens time', () => {
    const at = (iso) => g.grassDay(Date.parse(iso));
    expect(at('2026-12-25T00:04:59+02:00')).toBe(false);
    expect(at('2026-12-25T00:05:00+02:00')).toBe(true);
    expect(at('2026-12-26T00:04:59+02:00')).toBe(true);
    expect(at('2026-12-26T00:05:00+02:00')).toBe(false);
  });
  it('grass on the 25th earns the Christmas Day badge once the snow is back', () => {
    const s = { helpers: g.parseHelpers({}), stats: { grass_xmas: 1 }, achievements: [], total: 0, tool: 0, upgrades: [], prestige: 0 };
    const back = Date.parse('2026-12-26T10:00:00Z');
    expect(g.checkAchievements(s, back)).toContain('xmas_day');
    expect(g.checkAchievements({ ...s, stats: {}, achievements: [] }, back)).not.toContain('xmas_day');
  });
});

describe('/api/snow/grass', () => {
  let pool, app, alice, charId;
  const prevCache = process.env.SNOW_CACHE_MS;
  const call = (method, url, payload) => app.inject({ method, url, payload, headers: { cookie: alice.cookie } });
  const rest = () => pool.query("UPDATE snow_game SET stats = JSON_SET(COALESCE(stats, '{}'), '$.grass_click_ms', ?) WHERE character_id = ?", [Date.now() - 60e3, charId]); // a minute since the last touch
  const row = async () => (await pool.query('SELECT * FROM snow_game WHERE character_id = ?', [charId]))[0][0];

  beforeAll(async () => {
    process.env.SNOW_CACHE_MS = '0';
    pool = await setupTestDatabase();
    app = buildTestApp(pool);
    await app.ready();
    await truncateAll();
    alice = await registerUser(app);
    const [c] = await pool.query("INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, 'Alice', 'Brujah', '{}')", [alice.user.id]);
    charId = c.insertId;
    await setSetting('snow_enabled', 'true');
  });
  afterEach(() => { process.env.SNOW_GRASS = 'false'; });
  afterAll(async () => {
    if (prevCache === undefined) delete process.env.SNOW_CACHE_MS; else process.env.SNOW_CACHE_MS = prevCache;
    await setSetting('snow_market', '');
    await setSetting('snow_enabled', 'false');
    await app.close();
    await teardownTestDatabase();
  });

  it('is not there on a snow day', async () => {
    expect((await call('GET', '/api/snow/me')).statusCode).toBe(200);
    expect((await call('GET', '/api/snow/grass')).statusCode).toBe(404);
    expect((await call('POST', '/api/snow/grass', { count: 3 })).statusCode).toBe(404);
  });

  it('shuts the snow, counts the grass and leaves the snow save alone', async () => {
    const before = await row();
    process.env.SNOW_GRASS = 'true';
    for (const [m, u] of [['GET', 'me'], ['POST', 'click'], ['POST', 'buy'], ['GET', 'market'], ['GET', 'court']]) {
      expect((await call(m, `/api/snow/${u}`, m === 'POST' ? { count: 5 } : undefined)).statusCode).toBe(403);
    }
    expect((await call('GET', '/api/snow/grass')).json()).toMatchObject({ grass: 0 });
    const touch = async (count) => { await rest(); return (await call('POST', '/api/snow/grass', { count })).json(); };
    expect(await touch(3)).toMatchObject({ grass: 3 });
    for (let i = 0; i < 3; i++) await touch(2);
    for (const count of [-5, 'x', null, 0]) await call('POST', '/api/snow/grass', { count });
    expect((await call('GET', '/api/snow/grass')).json()).toMatchObject({ grass: 9 });
    expect((await call('POST', '/api/snow/grass', { count: 1e9 })).json().grass).toBeLessThan(9 + g.MAX_CPS); // moments after the last report
    await pool.query("UPDATE snow_game SET stats = JSON_SET(stats, '$.grass', 9) WHERE character_id = ?", [charId]);
    expect(await touch(1e9)).toMatchObject({ grass: 9 + g.MAX_CPS * g.CLICK_WINDOW_SECS });
    const after = await row();
    expect([after.balance, after.total, after.tick_ms]).toEqual([before.balance, before.total, before.tick_ms]);
    process.env.SNOW_GRASS = 'false';
    expect((await call('GET', '/api/snow/me')).statusCode).toBe(200);
    expect(JSON.parse((await row()).stats).grass).toBe(9 + g.MAX_CPS * g.CLICK_WINDOW_SECS); // a snow save keeps it
  });

  it('sells the tools in order, for grass, once each', async () => {
    process.env.SNOW_GRASS = 'true';
    const set = (grass) => pool.query("UPDATE snow_game SET stats = JSON_OBJECT('grass', ?) WHERE character_id = ?", [grass, charId]);
    const buy = async (count = 0) => (await call('POST', '/api/snow/grass', { count, buy: true })).json();
    await set(48);
    expect(await buy(1)).toMatchObject({ grass: 49, balance: 49, tool: 0 }); // one short
    await rest();
    expect(await buy(1)).toMatchObject({ grass: 50, balance: 0, tool: 1 });
    await rest();
    expect((await call('POST', '/api/snow/grass', { count: 3 })).json()).toMatchObject({ grass: 56, balance: 6 }); // two a touch
    await set(449); // enough for the first tool only
    await Promise.all([buy(), buy(), buy()]);
    expect(await buy()).toMatchObject({ balance: 399, tool: 1 });
    await set(1e7);
    for (let i = 0; i < g.GRASS_TOOLS.length + 2; i++) await buy();
    const spent = g.GRASS_TOOLS.reduce((a, x) => a + x.price, 0);
    expect(await buy()).toMatchObject({ grass: 1e7, balance: 1e7 - spent, tool: g.GRASS_TOOLS.length - 1 });
  });

  it('hires helpers that graze by the clock, at a rising price', async () => {
    process.env.SNOW_GRASS = 'true';
    const set = (stats) => pool.query('UPDATE snow_game SET stats = ? WHERE character_id = ?', [JSON.stringify(stats), charId]);
    const buy = async (id) => (await call('POST', '/api/snow/grass', { count: 0, buy: id })).json();
    await set({ grass: 24 });
    expect((await buy('rabbit')).crew[0]).toEqual({ owned: 0, price: 25 }); // one short
    await set({ grass: 60 });
    expect(await buy('rabbit')).toMatchObject({ balance: 35, rate: 0.5, crew: [{ owned: 1, price: 29 }, {}, {}, {}, {}, {}] });
    expect((await buy('rabbit')).crew[0]).toEqual({ owned: 2, price: 34 });
    for (const bad of ['nope', '__proto__', 7, {}, null]) expect((await buy(bad)).crew[0].owned).toBe(2);
    await set({ grass: 100, grass_h: { sheep: 10 }, grass_ms: Date.now() - 12 * 3600e3 }); // half a day away
    const { grass, balance, touch } = (await call('GET', '/api/snow/grass')).json();
    expect(Math.round(grass / 1000)).toBe(6480); // 12 h x 150/s
    expect(balance).toBe(grass);
    expect(touch).toBe(1 + 3); // a hand, plus 2% of 150
    const again = (await call('POST', '/api/snow/grass', { count: 0 })).json(); // settled once, not twice
    expect(again.grass - grass).toBeLessThan(150 * 30);
  });

  it('ranks everyone who touched grass, never the hidden, and tells the admin page', async () => {
    process.env.SNOW_GRASS = 'true';
    const season = (await row()).season;
    const add = async (name, hidden, stats) => {
      const u = await registerUser(app);
      const [c] = await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, ?, 'Toreador', '{}', ?)", [u.user.id, name, hidden]);
      await pool.query('INSERT INTO snow_game (season, character_id, stats) VALUES (?, ?, ?)', [season, c.insertId, JSON.stringify(stats)]);
    };
    await pool.query("UPDATE snow_game SET stats = JSON_OBJECT('grass', 500, 'grass_clicks', 7) WHERE character_id = ?", [charId]);
    await add('Bob', 0, { grass: 900 });
    await add('Secret', 1, { grass: 1e9 });
    await add('Indoors', 0, {});
    expect((await call('GET', '/api/snow/grass/board')).json().board).toEqual([
      { rank: 1, name: 'Bob', grass: 900, tool: 0, me: false }, { rank: 2, name: 'Alice', grass: 500, tool: 0, me: true },
    ]);
    const { sections } = await buildSnowStats(pool);
    const grass = JSON.stringify(sections.find((x) => x.id === 'grass'));
    expect(grass).toContain('Bob');
    expect(grass).not.toContain('Secret');
    expect(grass).toContain('A Very Hungry Rabbit'); // Alice hired the first one
  });

  it('still closes the stock market', async () => {
    const now = Date.now();
    await setSetting('snow_market', JSON.stringify({ open_ms: now - 864e5, close_ms: now + 864e5 }));
    expect((await call('GET', '/api/snow/market')).statusCode).toBe(200);
    await setSetting('snow_market', JSON.stringify({ open_ms: now - 864e5, close_ms: now - 1000 }));
    process.env.SNOW_GRASS = 'true';
    expect((await call('GET', '/api/snow/grass')).statusCode).toBe(200);
    const [[m]] = await pool.query("SELECT JSON_VALUE(state, '$.closed') AS closed FROM snow_market");
    expect(['1', 'true']).toContain(String(m.closed));
  });
});
