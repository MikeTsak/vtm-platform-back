// tests/snowCasino.test.js — Mike's Casino: the house edge of every table,
// blackjack rules, and the route (open days only, bets from balance, net moves
// total both ways, casino snow never counts as cleared snow, hole card hidden).
const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser } = require('./setup/helpers');
const { setSetting } = require('../utils/settings');
const c = require('../services/snowCasino');
const g = require('../services/snowGame');

// a fixed sequence of throws: seq(5, 0) returns 5, then 0, ...
const seq = (...xs) => { let i = 0; return () => xs[i++ % xs.length]; };
const cardOf = (rank) => rank - 1; // 1 = Ace .. 13 = King, spades

describe('casino rules', () => {
  it('slots return a little under the stake, exactly', () => {
    for (const m of Object.values(c.SLOTS)) {
      const W = m.syms.reduce((t, x) => t + x.w, 0);
      let ev = 0;
      for (const a of m.syms) for (const b of m.syms) for (const d of m.syms) ev += (a.w * b.w * d.w) / W ** 3 * c.slotPay(m, [a.id, b.id, d.id]);
      expect(ev).toBeGreaterThan(0.94);
      expect(ev).toBeLessThan(0.99);
    }
    expect(c.slotPay(c.SLOTS.clans, ['gangrel', 'gangrel', 'gangrel'])).toBe(500);
    expect(c.slotPay(c.SLOTS.clans, ['gangrel', 'brujah', 'gangrel'])).toBe(12);
    expect(c.slotPay(c.SLOTS.disciplines, ['celerity', 'potence', 'fortitude'])).toBe(3);
  });

  it('roulette, the wheel and the Rouse check all keep an edge', () => {
    let ev = 0;
    for (const pick of Object.keys(c.ROULETTE_BETS)) {
      ev = 0;
      for (let n = 0; n <= 36; n++) ev += c.playRoulette([{ pick, bet: 1 }], () => n).payout / 37;
      expect(ev).toBeCloseTo(36 / 37, 6);
    }
    expect(c.playRoulette([{ pick: 17, bet: 1 }], () => 17).payout).toBe(36);
    expect(c.playRoulette([{ pick: 'red', bet: 1 }], () => 0).payout).toBe(0);
    // several chips, one ball: 17 is black
    const many = c.rouletteBets([{ pick: 17, bet: 10 }, { pick: 'red', bet: 20 }, { pick: 'black', bet: 30 }, { pick: '17', bet: 10 }]);
    expect(many).toEqual([{ pick: 17, bet: 20 }, { pick: 'red', bet: 20 }, { pick: 'black', bet: 30 }]);
    expect(c.playRoulette(many, () => 17).payout).toBe(20 * 36 + 30 * 2);
    expect(c.rouletteBets([{ pick: 'red', bet: 5 }])).toBe(null);
    expect(c.rouletteBets([{ pick: '__proto__', bet: 50 }])).toBe(null);
    expect(c.rouletteBets([])).toBe(null);
    expect(c.rouletteBets(Array(50).fill({ pick: 'red', bet: 10 }))).toBe(null);
    expect(c.validRoulettePick('__proto__')).toBe(null);
    expect(c.validRoulettePick(37)).toBe(null);
    const wheel = c.WHEEL.reduce((t, x) => t + x, 0) / c.WHEEL.length;
    expect(wheel).toBeGreaterThan(0.9);
    expect(wheel).toBeLessThan(0.98);
    expect(c.playRouse(3, () => 5).x).toBeCloseTo(0.96 * 8); // all 6s
    expect(c.playRouse(3, seq(5, 5, 4)).x).toBe(0); // a 5 fails
  });

  it('blackjack: naturals, busts, the dealer draws to 17', () => {
    expect(c.handValue([cardOf(1), cardOf(1), cardOf(9)])).toBe(21);
    // player A+K, dealer 9+7: blackjack pays 3:2
    expect(c.bjDeal(10, seq(cardOf(1), cardOf(13), cardOf(9), cardOf(7)))).toMatchObject({ done: true, x: 2.5 });
    // both natural: push
    expect(c.bjDeal(10, seq(cardOf(1), cardOf(13), cardOf(1), cardOf(12)))).toMatchObject({ done: true, x: 1 });
    // 10+6 v 10+7, hit a King: bust
    const r = c.bjDeal(10, seq(cardOf(10), cardOf(6), cardOf(10), cardOf(7)));
    expect(r.done).toBe(false);
    expect(c.bjAct(r.hand, 'hit', () => cardOf(13))).toMatchObject({ done: true, x: 0 });
    // 10+9 stands v 10+6: dealer draws a 5 and has 21
    const s = c.bjDeal(10, seq(cardOf(10), cardOf(9), cardOf(10), cardOf(6)));
    expect(c.bjAct(s.hand, 'stand', () => cardOf(5))).toMatchObject({ done: true, x: 0 });
    // dealer busts
    const t = c.bjDeal(10, seq(cardOf(10), cardOf(9), cardOf(10), cardOf(6)));
    expect(c.bjAct(t.hand, 'stand', () => cardOf(13))).toMatchObject({ done: true, x: 2 });
  });

  it('casino days: only real dates, sorted, once', () => {
    expect(c.parseDays('["2026-12-15","2026-12-14","2026-12-15","nope",5]')).toEqual(['2026-12-14', '2026-12-15']);
    expect(c.parseDays('{')).toEqual([]);
  });
});

let pool, app, ann;
const call = (method, url, payload) => app.inject({ method, url, payload, headers: { cookie: ann.cookie } });
const today = () => g.athens(Date.now()).date;
const setRow = (cols) => pool.query(`UPDATE snow_game g JOIN characters ch ON ch.id = g.character_id SET ${Object.keys(cols).map((k) => `g.${k} = ?`).join(', ')} WHERE ch.user_id = ?`, [...Object.values(cols), ann.user.id]);

describe('casino route', () => {
  beforeAll(async () => {
    pool = await setupTestDatabase();
    await truncateAll();
    await pool.query('DELETE FROM snow_game');
    await pool.query('DELETE FROM snow_activity');
    app = buildTestApp(pool);
    await app.ready();
    ann = await registerUser(app);
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, 'Ann', 'Gangrel', '{}', 0)", [ann.user.id]);
    await setSetting('snow_enabled', 'true');
    await call('POST', '/api/snow/golden');
  });
  afterAll(async () => { await setSetting('snow_casino_days', '[]'); await setSetting('snow_enabled', 'false'); await app.close(); await teardownTestDatabase(); });

  it('is closed on a day that is not listed', async () => {
    await setSetting('snow_casino_days', '["2000-01-01"]');
    const r = await call('POST', '/api/snow/casino', { game: 'wheel', bet: 10 });
    expect(r.statusCode).toBe(404);
    // secret until the day: nothing a player can fetch mentions it
    for (const url of ['/api/snow/me', '/api/snow/feed']) expect((await call('GET', url)).body).not.toMatch(/casino/i);
    expect((await call('GET', '/api/snow/casino')).statusCode).toBe(404);
  });

  it('bets come out of balance and the net moves total both ways, never into cleared snow', async () => {
    await setSetting('snow_casino_days', JSON.stringify([today()]));
    await setRow({ balance: 1e6, total: 5e5 });
    expect((await call('POST', '/api/snow/casino', { game: 'wheel', bet: 2e6 })).statusCode).toBe(409);
    expect((await call('POST', '/api/snow/casino', { game: 'wheel', bet: 5 })).statusCode).toBe(400);
    expect((await call('POST', '/api/snow/casino', { game: 'roulette', pick: 'purple', bet: 100 })).statusCode).toBe(400);
    expect((await call('POST', '/api/snow/casino', { game: 'roulette', bets: [{ pick: 'red', bet: 6e5 }, { pick: 'black', bet: 6e5 }] })).statusCode).toBe(409);
    const [[{ snow0 }]] = await pool.query('SELECT COALESCE(SUM(snow), 0) AS snow0 FROM snow_activity');
    let won = false; let lost = false;
    for (let i = 0; i < 40 && !(won && lost); i++) {
      const prev = (await call('GET', '/api/snow/me')).json();
      const r = (await call('POST', '/api/snow/casino', { game: 'roulette', bets: [{ pick: 'red', bet: 700 }, { pick: 7, bet: 300 }] })).json();
      expect(r.played.stake).toBe(1000);
      expect(r.played.bets).toHaveLength(2);
      expect(r.balance).toBeCloseTo(prev.balance - 1000 + r.played.payout, 0);
      expect(r.total).toBeCloseTo(prev.total + r.played.net, 0);
      if (r.played.net > 0) won = true; else lost = true;
    }
    expect(won && lost).toBe(true);
    const [[{ snow1 }]] = await pool.query('SELECT COALESCE(SUM(snow), 0) AS snow1 FROM snow_activity');
    expect(Number(snow1)).toBe(Number(snow0)); // nothing produced, nothing counted
  });

  it('on the day it opens, the news bar says so first', async () => {
    const feed = (await call('GET', '/api/snow/feed')).json();
    expect(feed.lines[0]).toMatch(/Mike's Casino/);
    expect((await call('GET', '/api/snow/casino')).json().slots.clans.syms[0]).not.toHaveProperty('w');
  });

  it('a loss never takes total below zero', async () => {
    await setRow({ balance: 1e6, total: 100 });
    for (let i = 0; i < 30; i++) {
      const r = (await call('POST', '/api/snow/casino', { game: 'rouse', n: 5, bet: 5e4 })).json();
      expect(r.total).toBeGreaterThanOrEqual(0);
    }
  });

  it('blackjack keeps the hole card hidden and one hand at a time', async () => {
    await setRow({ balance: 1e6, total: 1e6 });
    let r;
    for (let i = 0; i < 20; i++) {
      r = (await call('POST', '/api/snow/casino', { game: 'blackjack', action: 'deal', bet: 100 })).json();
      if (r.casino.bj) break; // a hand still open (no natural)
    }
    expect(r.casino.bj.d).toHaveLength(1);
    expect((await call('POST', '/api/snow/casino', { game: 'blackjack', action: 'deal', bet: 100 })).statusCode).toBe(409);
    // the casino closing doesn't trap the hand
    await setSetting('snow_casino_days', '[]');
    const end = (await call('POST', '/api/snow/casino', { game: 'blackjack', action: 'stand' })).json();
    expect(end.played.hand.d.length).toBeGreaterThanOrEqual(2);
    expect(end.casino).toBeUndefined(); // closed and the hand is over: gone
  });

  it('admin edits the days', async () => {
    const admin = await registerUser(app);
    await pool.query("UPDATE users SET role='admin' WHERE id=?", [admin.user.id]);
    const login = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: admin.email, password: admin.password } });
    const cookie = login.cookies.map((k) => `${k.name}=${k.value}`).join('; ');
    const post = (days) => app.inject({ method: 'POST', url: '/api/admin/snow/casino-days', payload: { days }, headers: { cookie } });
    expect((await post(['15/12/2026'])).statusCode).toBe(400);
    expect((await post(['2026-12-25', '2026-12-15'])).json().days).toEqual(['2026-12-15', '2026-12-25']);
    expect((await call('POST', '/api/admin/snow/casino-days', { days: [] })).statusCode).toBe(403);
  });
});
