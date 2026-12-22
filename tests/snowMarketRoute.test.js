// Το Χρηματιστήριο του Αγίου Κάιν through the API: secret before it opens, trades move the board
// total by the gain or loss, dividends and gifts only balance, Touchstone gifts start working at
// Christmas, the close cashes everyone out once.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';

const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser } = require('./setup/helpers');
const { setSetting } = require('../utils/settings');

let pool, app, ann, bob;
const as = (u) => (method, url, payload) => app.inject({ method, url, payload, headers: { cookie: u.cookie } });
const row = async (u) => (await pool.query('SELECT g.balance, g.total, g.stats FROM snow_game g JOIN characters c ON c.id = g.character_id WHERE c.user_id = ?', [u.user.id]))[0][0];
const setMarket = (open, close) => setSetting('snow_market', JSON.stringify({ open_ms: open, close_ms: close }));

let prevCacheMs;
describe('the Christmas stock market', () => {
  beforeAll(async () => {
    prevCacheMs = process.env.SNOW_CACHE_MS;
    process.env.SNOW_CACHE_MS = '0'; // the market's times are read fresh (the test writes the setting directly)
    pool = await setupTestDatabase();
    await truncateAll();
    for (const t of ['snow_game', 'snow_activity', 'snow_events', 'snow_market', 'snow_market_trades', 'snow_gifts']) await pool.query(`DELETE FROM ${t}`);
    app = buildTestApp(pool);
    await app.ready();
    ann = await registerUser(app);
    bob = await registerUser(app);
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, 'Ann', 'Ventrue', ?, 0)",
      [ann.user.id, JSON.stringify({ touchstones: [{ name: 'Κυρία Λένα', conviction: 'x' }, 'Νίκος: ο θυρωρός'] })]);
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, 'Bob', 'Gangrel', '{}', 0)", [bob.user.id]);
    await setSetting('snow_enabled', 'true');
    await setSetting('snow_market', '');
    for (const u of [ann, bob]) await as(u)('GET', '/api/snow/me');
    await pool.query('UPDATE snow_game SET balance = 1e9, total = 1e9');
  });
  afterAll(async () => { if (prevCacheMs === undefined) delete process.env.SNOW_CACHE_MS; else process.env.SNOW_CACHE_MS = prevCacheMs; /* another file in this process may rely on it */ await setSetting('snow_market', ''); await setSetting('snow_enabled', 'false'); await app.close(); await teardownTestDatabase(); });

  it('is invisible before it opens', async () => {
    expect((await as(ann)('GET', '/api/snow/market')).statusCode).toBe(404);
    expect((await as(ann)('GET', '/api/snow/me')).json().market).toBeUndefined();
    await setMarket(Date.now() + 3600e3, Date.now() + 7200e3);
    expect((await as(ann)('POST', '/api/snow/market', { action: 'buy', t: 'VENT', snow: 1e6 })).statusCode).toBe(404);
  });

  it('opens with a company per clan; buying takes balance, selling moves total by the gain or loss', async () => {
    await setMarket(Date.now() - 1000, Date.now() + 7200e3);
    const g = (await as(ann)('GET', '/api/snow/market?gs=1')).json();
    expect(g.market.open).toBe(true);
    expect(g.market.stocks.map((s) => s.t).sort()).toEqual(['ALTR', 'BLOD', 'BOON', 'C777', 'EPKA', 'GANG', 'KRNS', 'KUMU', 'MASQ', 'POST', 'PYTH', 'SKNT', 'SNOW', 'TORE', 'VENT']); // TORE: Θύμιος, the NPC who plays the snow game
    expect(g.market.touchstones.map((t) => t.name)).toEqual(['Κυρία Λένα', 'Νίκος']); // names only, to their owner
    expect(g.market).toMatchObject({ open: true });
    expect((await as(ann)('GET', '/api/snow/me')).json().market).toMatchObject({ open: true });

    const b = (await as(ann)('POST', '/api/snow/market', { action: 'buy', t: 'VENT', snow: 1e8 })).json();
    expect(b.fill.snow).toBe(1e8);
    let r = await row(ann);
    expect(Number(r.balance)).toBeCloseTo(9e8, -3);
    expect(Number(r.total)).toBeCloseTo(1e9, -3);
    expect((await as(bob)('GET', '/api/snow/market')).json().market.board[0]).toMatchObject({ name: 'Ann' }); // portfolios are public

    const s = (await as(ann)('POST', '/api/snow/market', { action: 'sell', t: 'VENT', qty: 'all' })).json();
    expect(s.fill.net).toBeLessThan(0); // two spreads
    r = await row(ann);
    expect(Number(r.total)).toBeCloseTo(1e9 + s.fill.net, -3);
    const [trades] = await pool.query('SELECT kind FROM snow_market_trades ORDER BY id');
    expect(trades.map((t) => t.kind)).toEqual(['buy', 'sell']);
  });

  it('a Touchstone gift costs balance only and pays the shareholders as balance, never total', async () => {
    await as(bob)('POST', '/api/snow/market', { action: 'buy', t: 'VENT', snow: 1e7 });
    const m = (await as(ann)('GET', '/api/snow/market')).json().market;
    const w = m.touchstones[0].wish;
    const before = await row(ann);
    const bobBefore = await row(bob);
    const g = (await as(ann)('POST', '/api/snow/market', { action: 'gift', i: 0, t: w.t, product: w.product })).json();
    expect(g.gift).toMatchObject({ wished: true });
    const after = await row(ann);
    expect(Number(after.total)).toBe(Number(before.total));
    expect(JSON.parse(after.stats).tgift).toBeCloseTo(0.05);
    expect((await as(ann)('POST', '/api/snow/market', { action: 'gift', i: 0, t: w.t, product: w.product })).statusCode).toBe(409);
    if (w.t === 'VENT') {
      const c = (await as(bob)('POST', '/api/snow/market', { action: 'claim' })).json();
      expect(c.owed).toBeGreaterThan(0);
      const bobAfter = await row(bob);
      expect(Number(bobAfter.total)).toBe(Number(bobBefore.total));
    }
  });

  it('bonds, insurance and a bankruptcy: settled into balance and board total on the next request', async () => {
    const admin = await registerUser(app);
    await pool.query("UPDATE users SET role='admin' WHERE id=?", [admin.user.id]);
    const login = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: admin.email, password: admin.password } });
    admin.cookie = login.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
    require('../services/snowGame').ESPA.userId = admin.user.id; // ΕΣΠΑ is one user id (3 on prod)
    // no character: the ΑΑΔΕ's cut lands in the admin's practice row
    const aadeBal = async () => Number((await pool.query('SELECT balance FROM snow_game WHERE character_id = ?', [-admin.user.id]))[0][0]?.balance || 0);
    const aade0 = await aadeBal();
    await as(ann)('POST', '/api/snow/market', { action: 'buy', t: 'GANG', snow: 1e7 });
    expect((await aadeBal()) - aade0).toBeCloseTo(1e7 * 0.05, -1); // the ΑΑΔΕ's account
    // the admin trades in the open, as ΕΣΠΑ (not as an unnamed hidden player)
    await pool.query('UPDATE snow_game SET balance = 1e9, total = 1e9 WHERE character_id = ?', [-admin.user.id]);
    expect((await as(admin)('POST', '/api/snow/market', { action: 'buy', t: 'TORE', snow: 1e6 })).statusCode).toBe(200);
    expect((await as(bob)('GET', '/api/snow/market')).json().market.board.map((b) => b.name)).toContain('ΕΣΠΑ');
    expect((await as(bob)('GET', '/api/snow/market')).json().market.feed.map((f) => f.name)).toContain('ΕΣΠΑ'); // Τελευταίες κινήσεις
    expect((await as(bob)('GET', '/api/snow/market')).json().market.stocks.filter((x) => x.espa).map((x) => x.t)).toEqual(['TORE']); // its badge on the board
    expect((await as(bob)('GET', '/api/snow/feed')).json().lines.some((l) => l.includes('το ΕΣΠΑ αγόρασε TORE'))).toBe(true); // the news bar
    // unlimited: a 1e12 buy on a 5-snow purse goes through and the purse is untouched
    await pool.query('UPDATE snow_game SET balance = 5 WHERE character_id = ?', [-admin.user.id]);
    expect((await as(admin)('POST', '/api/snow/market', { action: 'buy', t: 'TORE', snow: 1e12 })).statusCode).toBe(200);
    expect(await aadeBal()).toBe(5);
    // and gifts: any amount, untaxed, free, from ΕΣΠΑ on the receiver's gift card
    const bobBal = Number((await row(bob)).balance);
    expect((await as(admin)('POST', '/api/snow/gift', { to: (await pool.query('SELECT id FROM characters WHERE user_id = ?', [bob.user.id]))[0][0].id, amount: 3e9 })).statusCode).toBe(200);
    expect(Number((await row(bob)).balance) - bobBal).toBeGreaterThanOrEqual(3e9);
    expect(await aadeBal()).toBe(5);
    expect((await as(bob)('GET', '/api/snow/me')).json().gifts[0]).toMatchObject({ from: 'ΕΣΠΑ', landed: 3e9 });
    const bd = (await as(ann)('POST', '/api/snow/market', { action: 'bond', t: 'GANG', snow: 1e7 })).json();
    expect(bd.bond).toMatchObject({ t: 'GANG', amt: 1e7 });
    const ins = (await as(ann)('POST', '/api/snow/market', { action: 'insure', t: 'GANG' })).json();
    expect(ins.insure.cover).toBeGreaterThan(1e7);
    const before = await row(ann);
    expect((await as(bob)('POST', '/api/admin/snow/market', { bust: 'GANG' })).statusCode).toBe(403);
    expect((await as(admin)('POST', '/api/admin/snow/market', { bust: 'GANG' })).json()).toEqual({ ok: true });
    const m = (await as(ann)('GET', '/api/snow/market')).json().market;
    expect(m.busts[0]).toMatchObject({ t: 'GANG' });
    expect(m.mine.pend.n).toBe(3); // lost shares, bond recovery, insurance
    // insured: the bond's 40% recovery plus the insurance for the rest, each less the ΑΑΔΕ's 5%
    expect(m.mine.pend.snow).toBeGreaterThan(ins.insure.cover * 0.94);
    expect(m.mine.pend.snow).toBeLessThan(ins.insure.cover);
    await as(ann)('POST', '/api/snow/market', { action: 'claim' });
    const after = await row(ann);
    expect(Number(after.balance) - Number(before.balance)).toBeCloseTo(m.mine.pend.snow, -2);
    const [k] = await pool.query("SELECT kind FROM snow_market_trades WHERE kind IN ('bust', 'recovery', 'insured') ORDER BY id");
    expect(k.map((x) => x.kind)).toEqual(['bust', 'recovery', 'insured']);
    const r2 = (await as(ann)('POST', '/api/snow/market', { action: 'bond', t: 'VENT', snow: 1e6 })).json();
    const red = (await as(ann)('POST', '/api/snow/market', { action: 'redeem', id: r2.bond.id })).json();
    expect(red.redeem.net).toBeLessThan(0); // early: the ΑΑΔΕ takes its cut
    const feed = (await as(bob)('GET', '/api/snow/feed')).json();
    expect(feed.lines.some((l) => /ΠΤΩΧΕΥΣΗ/.test(l))).toBe(true);
  });

  it('at Christmas: everyone cashed out once, the gifts start working, trading refused', async () => {
    const bobBefore = await row(bob);
    await setMarket(Date.now() - 7200e3, Date.now() - 1000);
    const g = (await as(ann)('GET', '/api/snow/market')).json().market;
    expect(g).toMatchObject({ open: false, closed: true, delivered: true });
    const bobAfter = await row(bob);
    expect(Number(bobAfter.balance)).toBeGreaterThan(Number(bobBefore.balance)); // paid while away
    expect(JSON.parse((await row(ann)).stats).tgift_on).toBe(1);
    expect((await as(ann)('GET', '/api/snow/me')).json().gift_bonus).toBeCloseTo(0.05);
    expect((await as(bob)('POST', '/api/snow/market', { action: 'buy', t: 'VENT', snow: 1e6 })).statusCode).toBe(409);
    const [closes] = await pool.query("SELECT COUNT(*) AS n FROM snow_market_trades WHERE kind = 'close'");
    await as(bob)('GET', '/api/snow/market');
    const [again] = await pool.query("SELECT COUNT(*) AS n FROM snow_market_trades WHERE kind = 'close'");
    expect(Number(again[0].n)).toBe(Number(closes[0].n));
    // Admin > Snow stats: the market section, built from the trades (never a Touchstone's name)
    const { buildSnowStats } = require('../services/snowStats');
    const st = await buildSnowStats(pool);
    const sec = st.sections.find((x) => x && x.id === 'market');
    expect(sec.cards.length).toBeGreaterThan(2);
    expect(JSON.stringify(sec)).not.toContain('Λένα');
    const tile = (label) => JSON.stringify(sec).match(new RegExp(`"label":"${label}"[^}]*?"value":"([^"]+)"`))?.[1];
    expect(tile('ΕΣΠΑ donated')).toMatch(/^3/); // its 3e9 gift
    expect(tile('Trades')).toBe('4'); // ann buy+sell, bob buy, ann GANG buy: ΕΣΠΑ's two buys are left out
  });
});
