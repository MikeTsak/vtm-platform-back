// Mike's Casino: the ONE shared roulette table through the API (everyone sees the bets, one ball).
import { describe, it, expect, beforeAll, afterAll } from 'vitest';

const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser } = require('./setup/helpers');
const { setSetting } = require('../utils/settings');
const g = require('../services/snowGame');
const R = require('../services/snowRoulette');

let pool, app, ann, bob;
const as = (u) => (method, url, payload) => app.inject({ method, url, payload, headers: { cookie: u.cookie } });
const today = () => g.athens(Date.now()).date;
// moves the round's clock on: the betting window closed `ms` ago
const age = async (ms) => {
  const [[row]] = await pool.query('SELECT state FROM snow_poker_tables WHERE id = ?', [R.ID]);
  const t = JSON.parse(row.state);
  t.close_ms -= ms;
  if (t.next_ms) t.next_ms -= ms;
  await pool.query('UPDATE snow_poker_tables SET state = ? WHERE id = ?', [JSON.stringify(t), R.ID]);
};
const bal = async (u) => (await as(u)('GET', '/api/snow/me')).json().balance;

describe('shared roulette', () => {
  beforeAll(async () => {
    pool = await setupTestDatabase();
    await truncateAll();
    for (const t of ['snow_game', 'snow_activity', 'snow_poker_tables', 'snow_casino_bets', 'snow_events']) await pool.query(`DELETE FROM ${t}`);
    app = buildTestApp(pool);
    await app.ready();
    ann = await registerUser(app);
    bob = await registerUser(app);
    for (const [u, n] of [[ann, 'Ann'], [bob, 'Bob']]) {
      await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, ?, 'Gangrel', '{}', 0)", [u.user.id, n]);
    }
    await setSetting('snow_enabled', 'true');
    await setSetting('snow_casino_days', JSON.stringify([today()]));
    for (const u of [ann, bob]) await as(u)('POST', '/api/snow/golden');
    await pool.query('UPDATE snow_game SET balance = 1e9, total = 1e9');
  });
  afterAll(async () => { await setSetting('snow_casino_days', '[]'); await setSetting('snow_enabled', 'false'); await app.close(); await teardownTestDatabase(); });

  it('the first chip opens betting; everybody sees every bet, nobody sees a ball yet', async () => {
    expect((await as(ann)('GET', '/api/snow/roulette')).json().roulette).toMatchObject({ phase: 'idle', players: [] });
    expect((await as(ann)('POST', '/api/snow/roulette', { bets: [{ pick: 'red', bet: 1 }] })).statusCode).toBe(400); // under the minimum
    expect((await as(ann)('POST', '/api/snow/roulette', { bets: [{ pick: 'red', bet: 5e9 }] })).statusCode).toBe(409); // more than you hold
    const a = (await as(ann)('POST', '/api/snow/roulette', { bets: [{ pick: 'red', bet: 1000 }, { pick: 17, bet: 500 }] })).json();
    expect(a.balance).toBeCloseTo(1e9 - 1500, -1); // the stake leaves your balance now
    expect(a.roulette).toMatchObject({ phase: 'betting', round: 1, mine: { red: 1000, 17: 500 } });
    const bobBets = { bets: [{ pick: 'red', bet: 200 }, { pick: 'black', bet: 300 }] };
    await as(bob)('POST', '/api/snow/roulette', bobBets);
    // taking your chips back before close: the stake returns, you vanish from the table
    expect((await as(bob)('POST', '/api/snow/roulette', { action: 'cancel' })).json()).toMatchObject({ roulette: { players: [{ name: 'Ann' }] } });
    expect(await bal(bob)).toBeCloseTo(1e9, -1);
    expect((await as(bob)('POST', '/api/snow/roulette', { action: 'cancel' })).statusCode).toBe(409);
    await as(bob)('POST', '/api/snow/roulette', bobBets);
    const v = (await as(bob)('GET', '/api/snow/roulette')).json().roulette;
    expect(v.players[0]).toMatchObject({ name: 'Ann', lines: { red: 1000, 17: 500 } }); // everybody's chips are public
    expect(v.feed).toEqual([{ name: 'Ann', amount: 1500, pick: 'red', more: 1 }, { name: 'Bob', amount: 500, pick: 'black', more: 1 }]);
    expect(v.spots).toEqual({ red: 1200, 17: 500, black: 300 });
    expect(v.players.map((p) => [p.name, p.total, p.me])).toEqual([['Ann', 1500, false], ['Bob', 500, true]]);
    expect(v).not.toHaveProperty('n');
    expect(v.close_ms - v.now).toBeLessThanOrEqual(R.BET_MS);
  });

  it('at close the ball is thrown for all; no more chips; then everyone is paid once', async () => {
    await age(R.BET_MS + 1);
    const spin = (await as(bob)('GET', '/api/snow/roulette')).json().roulette;
    expect(spin.phase).toBe('spin');
    expect(spin.n).toBeGreaterThanOrEqual(0);
    expect((await as(ann)('GET', '/api/snow/roulette')).json().roulette.n).toBe(spin.n); // the same ball on every screen
    expect((await as(ann)('POST', '/api/snow/roulette', { bets: [{ pick: 'red', bet: 100 }] })).statusCode).toBe(409);
    const annBefore = await bal(ann);
    expect(annBefore).toBeCloseTo(1e9 - 1500, -1); // not paid before the ball has stopped

    await age(R.SPIN_MS);
    const done = (await as(ann)('GET', '/api/snow/roulette?gs=1')).json();
    expect(done.roulette).toMatchObject({ phase: 'result', n: spin.n, history: [spin.n] });
    expect(done.roulette.board.map((x) => x.name).sort()).toEqual(['Ann', 'Bob']);
    const mine = done.roulette.result;
    expect(mine.stake).toBe(1500);
    expect(done.balance).toBeCloseTo(1e9 - 1500 + mine.payout, -1);
    expect(done.total).toBeCloseTo(Math.max(0, 1e9 + mine.net), -1); // the net moves the board total
    await as(bob)('GET', '/api/snow/roulette'); // a second poll never pays twice
    expect((await as(ann)('GET', '/api/snow/me')).json().balance).toBeCloseTo(done.balance, -1);
    const [rows] = await pool.query("SELECT character_id, stake, payout, net FROM snow_casino_bets WHERE game = 'roulette'");
    expect(rows).toHaveLength(2);
    expect(rows.find((r) => Number(r.stake) === 1500)).toMatchObject({ payout: mine.payout, net: mine.net });
  });

  it('a new round clears the old result, and betting again pays your last round on the spot', async () => {
    expect((await as(bob)('POST', '/api/snow/roulette', { bets: [{ pick: 'even', bet: 400 }] })).statusCode).toBe(409); // the results are still up
    await age(R.RESULT_MS); // ...then the next round opens by itself
    expect((await as(bob)('GET', '/api/snow/roulette')).json().roulette).toMatchObject({ phase: 'betting', round: 2, players: [] });
    const b = await as(bob)('POST', '/api/snow/roulette', { bets: [{ pick: 'even', bet: 400 }] });
    expect(b.json().roulette).toMatchObject({ phase: 'betting', round: 2, mine: { even: 400 } });
    expect(b.json().roulette).not.toHaveProperty('result');
    await age(R.BET_MS + R.SPIN_MS + R.RESULT_MS + 1); // round 2 is over and round 3 already open, nobody polled
    const before = await bal(bob);
    const again = (await as(bob)('POST', '/api/snow/roulette', { bets: [{ pick: 'odd', bet: 100 }] })).json(); // settles round 2 (yours, in memory), opens round 3
    expect(again.roulette).toMatchObject({ phase: 'betting', round: 3, history: expect.any(Array) });
    expect(again.roulette.history).toHaveLength(2);
    expect(again.balance).toBeLessThanOrEqual(before - 100 + 800 + 1); // paid at most x2 on a 400 even-money bet
    expect(again.balance).toBeGreaterThanOrEqual(before - 100 - 1);
    const [[{ c }]] = await pool.query("SELECT COUNT(*) AS c FROM snow_casino_bets WHERE game = 'roulette'");
    expect(c).toBe(3); // Ann, Bob, and Bob's second round: each logged once
  });

  it('closed: nobody finds the table, and a round in the air still ends and pays', async () => {
    await setSetting('snow_casino_days', '[]');
    expect((await as(ann)('POST', '/api/snow/roulette', { bets: [{ pick: 'red', bet: 100 }] })).statusCode).toBe(404);
    expect((await as(ann)('GET', '/api/snow/roulette')).json().roulette.phase).toBe('betting'); // Bob's round 3 is live: still watchable
    await age(R.BET_MS + R.SPIN_MS + 1);
    expect((await as(ann)('GET', '/api/snow/roulette')).json().roulette.phase).toBe('result');
    expect((await as(ann)('GET', '/api/snow/roulette')).statusCode).toBe(404); // over: the closed casino is a plain 404 again
    const [[{ c }]] = await pool.query("SELECT COUNT(*) AS c FROM snow_casino_bets WHERE game = 'roulette'");
    expect(c).toBe(4);
  });

  it('a round that opens by itself and gets no bets goes back to idle without a spin', () => {
    const t = R.newTable();
    Object.assign(t, { phase: 'result', next_ms: 1000, history: [5], round: 4 });
    R.tick(t, 1000);
    expect(t).toMatchObject({ phase: 'betting', round: 5, close_ms: 1000 + R.BET_MS });
    expect(R.tick(t, 1000 + R.BET_MS)).toEqual([]);
    expect(t).toMatchObject({ phase: 'idle', n: null, history: [5] });
  });
});
