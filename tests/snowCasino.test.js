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
    expect(c.rouletteBets(Array(50 + c.INSIDE.size).fill({ pick: 'red', bet: 10 }))).toBe(null);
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
    // both natural: his Ace up offers insurance first, then a push
    const both = c.bjDeal(10, seq(cardOf(1), cardOf(13), cardOf(1), cardOf(12)));
    expect(both).toMatchObject({ done: false, hand: { phase: 'insure' } });
    expect(c.bjAct(both.hand, 'noinsure')).toMatchObject({ done: true, x: 1 });
    // a ten up: he peeks at once, his blackjack ends it
    expect(c.bjDeal(10, seq(cardOf(9), cardOf(8), cardOf(13), cardOf(1)))).toMatchObject({ done: true, x: 0 });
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

  it('roulette inside bets: every split, street, corner and line keeps 36/37', () => {
    expect(c.INSIDE.size).toBe(108); // 60 splits, 12 streets, 22 corners, 11 lines, 2 trios, first four
    for (const pick of c.INSIDE) {
      let ev = 0;
      for (let n = 0; n <= 36; n++) ev += c.playRoulette([{ pick, bet: 1 }], () => n).payout / 37;
      expect(ev).toBeCloseTo(36 / 37, 9);
    }
    expect(c.validRoulettePick('2-1')).toBe('1-2');
    expect(c.validRoulettePick('3-4')).toBe(null); // end of one row, start of the next
    expect(c.validRoulettePick('1-5')).toBe(null);
    expect(c.validRoulettePick('0-3-2-1')).toBe('0-1-2-3');
    expect(c.validRoulettePick('1-2-1')).toBe(null);
    expect(c.playRoulette([{ pick: '17-20', bet: 10 }], () => 20).payout).toBe(180);
    expect(c.playRoulette([{ pick: '31-32-33-34-35-36', bet: 10 }], () => 33).payout).toBe(60);
    expect(c.rouletteBets([{ pick: '2-1', bet: 10 }, { pick: '1-2', bet: 20 }])).toEqual([{ pick: '1-2', bet: 30 }]);
  });

  it('blackjack insurance: half the stake, pays 2:1 on his blackjack', () => {
    // you 10+8, he A+K: insured, the hand loses, insurance pays 3x its 5
    const a = c.bjDeal(10, seq(cardOf(10), cardOf(8), cardOf(1), cardOf(13)));
    expect(a.hand.phase).toBe('insure');
    expect(c.bjAct(a.hand, 'insure')).toMatchObject({ done: true, stake: 15, payout: 15 });
    // he has no blackjack: the insurance is gone, the hand plays on
    const b = c.bjDeal(10, seq(cardOf(10), cardOf(8), cardOf(1), cardOf(6)));
    const r = c.bjAct(b.hand, 'insure');
    expect(r.done).toBe(false);
    expect(c.bjStake(r.hand)).toBe(15);
    // stand on 18 v A+6 (soft 17, he stands): win the hand, lose the insurance
    expect(c.bjAct(r.hand, 'stand')).toMatchObject({ done: true, stake: 15, payout: 20 });
    // playing on without answering declines it
    const d = c.bjDeal(10, seq(cardOf(10), cardOf(8), cardOf(1), cardOf(13)));
    expect(c.bjAct(d.hand, 'stand')).toMatchObject({ done: true, stake: 10, payout: 0 });
  });

  it('blackjack split: two hands, one extra stake, aces get one card', () => {
    // 8+8 v 10+7: split, each 8 draws a 10, both stand on 18 v 17: two wins
    const a = c.bjDeal(10, seq(cardOf(8), cardOf(8), cardOf(10), cardOf(7)));
    expect(c.canSplit(a.hand)).toBe(true);
    let r = c.bjAct(a.hand, 'split', () => cardOf(10));
    expect(r.hand.hands).toHaveLength(2);
    expect(c.canSplit(r.hand)).toBe(false); // no resplit
    expect(c.canDouble(r.hand)).toBe(true); // double after split
    r = c.bjAct(r.hand, 'stand');
    expect(r).toMatchObject({ done: false, hand: { at: 1 } });
    const fin = c.bjAct(r.hand, 'stand');
    expect(fin).toMatchObject({ done: true, stake: 20, payout: 40 });
    const rows = c.bjRows(fin.hand); // one logged bet per hand, same totals as the round
    expect(rows.map((x) => [x[1], x[2]])).toEqual([[10, 20], [10, 20]]);
    // K+Q are both ten: they split too
    expect(c.canSplit(c.bjDeal(10, seq(cardOf(13), cardOf(12), cardOf(9), cardOf(7))).hand)).toBe(true);
    // aces: one card each, done at once; A+K there pays even money, not 3:2
    const aces = c.bjDeal(10, seq(cardOf(1), cardOf(1), cardOf(10), cardOf(9)));
    const s = c.bjAct(aces.hand, 'split', seq(cardOf(13), cardOf(5)));
    expect(s.done).toBe(true);
    expect(s.hand.hands.map((h) => h.x)).toEqual([2, 0]); // 21 beats 19, 16 loses
    expect(s).toMatchObject({ stake: 20, payout: 20 });
    // a bust hand never makes him draw when it is the only one
    const bust = c.bjDeal(10, seq(cardOf(10), cardOf(6), cardOf(10), cardOf(2)));
    const end = c.bjAct(bust.hand, 'hit', () => cardOf(13));
    expect(end).toMatchObject({ done: true, payout: 0 });
    expect(end.hand.d).toHaveLength(2);
  });

  it('blackjack hands dealt before split existed still play out', () => {
    const t = c.bjTable({ bet: 10, p: [cardOf(10), cardOf(9)], d: [cardOf(10), cardOf(6)] });
    expect(c.bjAct(t, 'stand', () => cardOf(13))).toMatchObject({ done: true, payout: 20 });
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

  it('blackjack: an old-shape hand finishes, split takes its stake, inside bets are taken', async () => {
    await setSetting('snow_casino_days', JSON.stringify([today()]));
    const setBj = (bj) => pool.query(`UPDATE snow_game g JOIN characters ch ON ch.id = g.character_id SET g.stats = JSON_SET(g.stats, '$.bj', JSON_EXTRACT(?, '$')) WHERE ch.user_id = ?`, [JSON.stringify(bj), ann.user.id]);
    await setRow({ balance: 1e6, total: 1e6 });
    await setBj({ bet: 100, p: [cardOf(10), cardOf(9)], d: [cardOf(10), cardOf(7)] });
    const me = (await call('GET', '/api/snow/me')).json();
    expect(me.casino.bj).toMatchObject({ pv: 19, hands: [{ pv: 19 }], phase: 'play', d: [cardOf(10)] });
    const end = (await call('POST', '/api/snow/casino', { game: 'blackjack', action: 'stand' })).json();
    expect(end.played).toMatchObject({ stake: 100, payout: 200 });
    // a pair of 8s: the split costs one more stake
    await setBj({ v: 2, bet: 100, d: [cardOf(10), cardOf(7)], hands: [{ c: [cardOf(8), cardOf(21)], bet: 100 }], at: 0, phase: 'play', ins: null });
    const before = (await call('GET', '/api/snow/me')).json().balance;
    const sp = (await call('POST', '/api/snow/casino', { game: 'blackjack', action: 'split' })).json();
    expect(sp.balance).toBeCloseTo(before - 100, 0);
    expect(sp.casino.bj.hands).toHaveLength(2);
    expect((await call('POST', '/api/snow/casino', { game: 'blackjack', action: 'split' })).statusCode).toBe(409);
    // finishing the split round logs one bet per hand, not one for the round
    const rowsBefore = async () => (await pool.query(`SELECT COUNT(*) n, COALESCE(SUM(stake), 0) stake FROM snow_casino_bets b JOIN characters ch ON ch.id = b.character_id WHERE ch.user_id = ? AND b.game = 'blackjack' AND b.detail LIKE '%"split":true%'`, [ann.user.id]))[0][0];
    await call('POST', '/api/snow/casino', { game: 'blackjack', action: 'stand' });
    await call('POST', '/api/snow/casino', { game: 'blackjack', action: 'stand' });
    expect(await rowsBefore()).toMatchObject({ n: 2, stake: 200 });
    await setBj(null);
    const r = (await call('POST', '/api/snow/casino', { game: 'roulette', bets: [{ pick: '0-1-2-3', bet: 100 }, { pick: '1-5', bet: 100 }] }));
    expect(r.statusCode).toBe(400);
    expect((await call('POST', '/api/snow/casino', { game: 'roulette', bets: [{ pick: '0-1-2-3', bet: 100 }] })).json().played.bets[0].pick).toBe('0-1-2-3');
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
