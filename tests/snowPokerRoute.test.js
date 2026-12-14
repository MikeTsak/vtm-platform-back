// Mike's Casino poker through the API: two players at one table.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';

const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser } = require('./setup/helpers');
const { setSetting } = require('../utils/settings');
const g = require('../services/snowGame');

let pool, app, ann, bob;
const as = (u) => (method, url, payload) => app.inject({ method, url, payload, headers: { cookie: u.cookie } });
const today = () => g.athens(Date.now()).date;

describe('poker route', () => {
  beforeAll(async () => {
    pool = await setupTestDatabase();
    await truncateAll();
    for (const t of ['snow_game', 'snow_activity', 'snow_poker_tables', 'snow_poker_sessions', 'snow_poker_hands', 'snow_casino_bets']) await pool.query(`DELETE FROM ${t}`);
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
    await pool.query('UPDATE snow_game SET balance = 1e6, total = 1e6');
  });
  afterAll(async () => { await setSetting('snow_casino_days', '[]'); await setSetting('snow_enabled', 'false'); await app.close(); await teardownTestDatabase(); });

  it('two players sit, a hand is dealt, each sees only their own cards', async () => {
    const lobby = (await as(ann)('GET', '/api/snow/poker')).json();
    expect(lobby.tables[0]).toMatchObject({ id: 1, bb: 1000, players: 0 });
    expect((await as(ann)('POST', '/api/snow/poker/1', { action: 'sit', seat: 0, buy_in: 5000 })).statusCode).toBe(409); // under 20 BB
    expect((await as(ann)('POST', '/api/snow/poker/1', { action: 'sit', seat: 0, buy_in: 5e6 })).statusCode).toBe(409); // more than you hold
    const a = (await as(ann)('POST', '/api/snow/poker/1', { action: 'sit', seat: 0, buy_in: 1e5 })).json();
    expect(a.balance).toBeCloseTo(9e5, -2);
    expect(a.poker.hand).toBe(null); // alone: waiting for players
    expect((await as(bob)('POST', '/api/snow/poker/1', { action: 'sit', seat: 0, buy_in: 1e5 })).statusCode).toBe(409); // taken
    const b = (await as(bob)('POST', '/api/snow/poker/1', { action: 'sit', seat: 3, buy_in: 2e5 })).json();
    expect(b.poker.hand.no).toBe(1);
    expect(b.poker.seats[3].cards).toHaveLength(2);
    expect(b.poker.seats[0].cards).toBe(null);
    expect(b.poker.seats[0].name).toBe('Ann');
    expect(JSON.stringify(b.poker)).not.toMatch(/deck/);
    expect((await as(ann)('POST', '/api/snow/poker/2', { action: 'sit', seat: 0, buy_in: 1e8 })).statusCode).toBe(409); // one table at a time
  });

  it('acting needs the current seq and your turn; folding ends the hand', async () => {
    const v = (await as(ann)('GET', '/api/snow/poker/1')).json();
    const turn = v.hand.turn;
    const [mover, other] = turn === 0 ? [ann, bob] : [bob, ann];
    expect((await as(other)('POST', '/api/snow/poker/1', { action: 'fold', seq: v.seq })).statusCode).toBe(409);
    expect((await as(mover)('POST', '/api/snow/poker/1', { action: 'fold', seq: v.seq - 1 })).statusCode).toBe(409);
    const r = (await as(mover)('POST', '/api/snow/poker/1', { action: 'fold', seq: v.seq })).json();
    expect(r.poker.hand.result.winners).toHaveLength(1);
    expect(r.poker.hand.result.shown).toEqual({}); // no showdown: nothing shown
  });

  it('standing up pays the stack back, moves total by the net and logs the session', async () => {
    const before = (await as(ann)('GET', '/api/snow/me')).json();
    const r = (await as(ann)('POST', '/api/snow/poker/1', { action: 'leave' })).json();
    expect(r.balance).toBeCloseTo(before.balance + r.left.stack, -2);
    expect(r.total).toBeCloseTo(before.total + r.left.net, -2);
    const [[sess]] = await pool.query('SELECT buy_in, cash_out, hands, reason, left_at FROM snow_poker_sessions WHERE table_id = 1 ORDER BY id LIMIT 1');
    expect(sess).toMatchObject({ buy_in: 1e5, cash_out: r.left.stack, hands: 1, reason: 'left' });
    const [[bet]] = await pool.query("SELECT stake, payout, net FROM snow_casino_bets WHERE game = 'poker'");
    expect(bet).toMatchObject({ stake: 1e5, payout: r.left.stack });
    const [hands] = await pool.query('SELECT hand_no, winners FROM snow_poker_hands');
    expect(hands.length).toBeLessThanOrEqual(1); // logged once its result has been shown
  });

  it('closed: the lobby is a plain 404, but a player still seated can play out and leave', async () => {
    await setSetting('snow_casino_days', '["2000-01-01"]');
    expect((await as(ann)('GET', '/api/snow/poker')).statusCode).toBe(404);
    expect((await as(ann)('GET', '/api/snow/poker/1')).statusCode).toBe(404);
    expect((await as(bob)('GET', '/api/snow/poker')).statusCode).toBe(200); // still seated
    const r = (await as(bob)('POST', '/api/snow/poker/1', { action: 'leave' })).json();
    expect(r.left.stack).toBeGreaterThan(0);
    expect((await as(bob)('GET', '/api/snow/poker')).statusCode).toBe(404);
  });

  it('every other casino bet is logged in full', async () => {
    await setSetting('snow_casino_days', JSON.stringify([today()]));
    await as(ann)('POST', '/api/snow/casino', { game: 'roulette', bets: [{ pick: 'red', bet: 100 }, { pick: 7, bet: 50 }] });
    await as(ann)('POST', '/api/snow/casino', { game: 'slots', machine: 'clans', bet: 100 });
    const [rows] = await pool.query("SELECT game, stake, detail FROM snow_casino_bets WHERE game <> 'poker' ORDER BY id");
    expect(rows.map((x) => [x.game, x.stake])).toEqual([['roulette', 150], ['slots_clans', 100]]);
    expect(JSON.parse(rows[0].detail).bets).toHaveLength(2);
    expect(JSON.parse(rows[1].detail).reels).toHaveLength(3);
  });
});
