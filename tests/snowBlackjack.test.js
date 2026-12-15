// Shared blackjack tables (services/snowBlackjack.js): rounds of random play by
// several seats; every chip is accounted for, and the rules hold.
import { describe, it, expect } from 'vitest';
import bj from '../services/snowBlackjack.js';
import casino from '../services/snowCasino.js';

const def = bj.TABLES[0];
const seat3 = (t, now) => {
  for (let i = 0; i < 3; i++) expect(bj.sit(t, i, { c: 100 + i, name: `P${i}`, stack: def.min * 40 }, now)).toBeNull();
};
// a deck that deals these cards in order (then random)
const rig = (cards) => { const q = [...cards]; return (n) => (q.length ? q.shift() : Math.floor(Math.random() * n)); };

describe('shared blackjack table', () => {
  it('conserves chips over many random rounds', () => {
    const t = bj.newTable(def);
    let now = 1e6;
    seat3(t, now);
    const chips = () => t.seats.reduce((a, s) => a + (s ? s.stack + s.bet : 0), 0);
    let house = 0;
    const start = chips();
    for (let round = 0; round < 300; round++) {
      for (let i = 0; i < 3; i++) {
        const o = bj.options(t, i);
        if (o?.bet) bj.act(t, i, { type: 'bet', amount: Math.min(o.bet.max, def.min * (1 + (round % 3))) }, now);
      }
      for (let guard = 0; guard < 60 && t.hand && !t.hand.result; guard++) {
        for (let i = 0; i < 3; i++) {
          const o = bj.options(t, i);
          if (!o) continue;
          if (o.insure != null) { bj.act(t, i, { type: Math.random() < 0.5 ? 'insure' : 'noinsure' }, now); continue; }
          const moves = ['hit', 'stand', ...(o.double ? ['double'] : []), ...(o.split ? ['split'] : [])].filter((m) => m !== 'hit' || o.hit);
          expect(bj.act(t, i, { type: moves[Math.floor(Math.random() * moves.length)] }, now)).toBeNull();
        }
      }
      expect(t.hand?.result).toBeTruthy();
      const rec = bj.handRecord(t);
      house += rec.players.reduce((a, p) => a + p.put, 0) - rec.winners.reduce((a, w) => a + w.amount + rec.players.find((p) => p.seat === w.seat).put, 0);
      now += bj.SHOW_MS + 1;
      for (const s of t.seats) if (s) s.seen_ms = now;
      bj.tick(t, now, true);
      expect(t.hand).toBeNull();
      if (t.seats.some((s) => !s)) break; // somebody went broke and left
    }
    expect(chips() + house).toBeCloseTo(start, 3);
  });

  it('pays a natural 3:2 and plays the dealer once, after everyone', () => {
    const t = bj.newTable(def);
    seat3(t, 0);
    // seat 0: A K (blackjack), seat 1: 10 6, seat 2: 9 9; dealer 7 up, 9 down, then draws
    const r = rig([0, 12, 9, 5, 8, 21, 6, 8]);
    for (let i = 0; i < 3; i++) bj.act(t, i, { type: 'bet', amount: def.min * 2 }, 0, r);
    const h = t.hand;
    expect(h.players[0].hands[0].done).toBe(true); // nothing to play on a blackjack
    expect(h.turn).toBe(1);
    expect(h.d.length).toBe(2); // he has not drawn while seats are still to play
    bj.act(t, 1, { type: 'stand' }, 0, r);
    expect(h.d.length).toBe(2);
    expect(bj.options(t, 2).split).toBe(true);
    bj.act(t, 2, { type: 'stand' }, 0, r);
    expect(h.result).toBeTruthy();
    expect(h.players[0].payout).toBe(def.min * 2 * 2.5);
    expect(casino.handValue(h.d)).toBeGreaterThanOrEqual(16);
  });

  it('a dealer blackjack ends the round at once; insurance pays 2:1', () => {
    const t = bj.newTable(def);
    seat3(t, 0);
    const r = rig([9, 5, 9, 6, 9, 7, 0, 12]); // three 16s and 17s; dealer A up, K down
    for (let i = 0; i < 3; i++) bj.act(t, i, { type: 'bet', amount: def.min * 2 }, 0, r);
    expect(t.hand.phase).toBe('insure');
    const before = t.seats[0].stack;
    bj.act(t, 0, { type: 'insure' }, 0, r);
    bj.act(t, 1, { type: 'noinsure' }, 0, r);
    expect(t.hand.result).toBeFalsy();
    bj.tick(t, bj.INS_MS + 1, true, r); // seat 2 never answers: declined
    expect(t.hand.result).toBeTruthy();
    expect(t.hand.result.dbj).toBe(true);
    expect(t.seats[0].stack).toBe(before - def.min + def.min * 3); // the insurance back 2:1, the bet lost
  });

  it('times out to stand, sits out the idle, and does not let you leave mid-round', () => {
    const t = bj.newTable(def);
    seat3(t, 0);
    bj.act(t, 0, { type: 'bet', amount: def.min }, 0, rig([9, 5, 9, 6]));
    expect(t.hand).toBeNull(); // the others have BET_MS to join
    bj.tick(t, bj.BET_MS + 1, true, rig([9, 5, 9, 6]));
    expect(t.hand).toBeTruthy();
    expect(Object.keys(t.hand.players)).toEqual(['0']);
    expect(bj.stand(t, 0)).toBeNull();
    const until = t.hand.deadline_ms;
    if (!t.hand.result) {
      bj.tick(t, until + 1, true);
      expect(t.hand.result || t.hand.phase === 'insure' || t.hand.turn === -1).toBeTruthy();
    }
  });

  it('a bet waiting for the deal comes back when you stand up', () => {
    const t = bj.newTable(def);
    seat3(t, 0);
    bj.act(t, 1, { type: 'bet', amount: def.min * 3 }, 0);
    const s = bj.stand(t, 1);
    expect(s.stack).toBe(def.min * 40);
  });
});
