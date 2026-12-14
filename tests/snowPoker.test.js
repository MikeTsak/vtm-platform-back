// Mike's Casino poker rules (services/snowPoker.js): pure, no database.
import { describe, it, expect } from 'vitest';

const p = require('../services/snowPoker');

const R = 'A23456789TJQK';
// 'As' -> card: suit s/h/d/c = 0..3, rank A=0 .. K=12 (the blackjack table's numbering)
const c = (x) => 'shdc'.indexOf(x[1]) * 13 + R.indexOf(x[0]);
const cs = (str) => str.split(' ').map(c);

// a table with fixed seats; deck is dealt from the end (pop), so list it backwards
function table(stacks, now = 0) {
  const t = p.newTable({ id: 1, name: 'T', bb: 100 });
  stacks.forEach((s, i) => { if (s != null) p.sit(t, i, { c: 100 + i, name: `P${i}`, stack: 1e9 }, now); });
  stacks.forEach((s, i) => { if (s != null) t.seats[i].stack = s; });
  return t;
}
// shuffle that yields `top` first (pop order), then the rest
const rigged = (top) => () => 0 && top;
function deal(t, holes, board, now = 0) {
  // build the deck: pops come off the end
  const want = [];
  const ids = t.seats.map((s, i) => (s && s.stack > 0 ? i : -1)).filter((i) => i >= 0);
  for (const i of ids) want.push(...cs(holes[i]));
  const b = cs(board);
  const rest = Array.from({ length: 52 }, (_, i) => i).filter((x) => !want.includes(x) && !b.includes(x));
  // burn, flop(3), burn, turn, burn, river
  const tail = [rest.pop(), b[0], b[1], b[2], rest.pop(), b[3], rest.pop(), b[4]];
  const deck = [...rest, ...tail.reverse(), ...want.reverse()];
  const orig = p.shuffle;
  const ok = p.startHand(t, now, () => 0);
  // replace the dealt state with ours
  const h = t.hand;
  for (const i of ids) { h.players[i].hole = cs(holes[i]); }
  h.deck = deck.slice(0, deck.length - want.length);
  void orig; void rigged;
  return ok;
}

describe('hand ranking', () => {
  const s = (x) => p.best(cs(x)).score;
  it('orders the categories and the kickers', () => {
    expect(p.best(cs('As Ks Qs Js Ts 2d 3c')).name).toBe('Κέντα χρώμα');
    expect(s('9c 9d 9h 9s 2d')).toBeGreaterThan(s('Kc Kd Kh 2s 2d'));
    expect(s('Kc Kd Kh 2s 2d')).toBeGreaterThan(s('2c 5c 8c Jc Kc'));
    expect(s('2c 5c 8c Jc Kc')).toBeGreaterThan(s('9c Td Jh Qs Kd'));
    expect(s('As 2d 3h 4s 5c')).toBeLessThan(s('2d 3h 4s 5c 6d')); // the wheel is the lowest straight
    expect(p.best(cs('As 2d 3h 4s 5c Kd Kh')).name).toBe('Κέντα');
    expect(s('Ah Ad Kc 7s 2d')).toBeGreaterThan(s('Ah Ad Qc Js Td')); // kicker
    expect(s('Ah Ad Kc 7s 2d')).toBe(s('As Ac Kd 7h 2c')); // exact tie
    expect(s('Ah Ad 7c 7s Kd 2c 2d')).toBe(s('Ah Ad 7c 7s Kd 3c 4d')); // two best pairs, same kicker
  });
});

describe('a hand at the table', () => {
  it('heads up: the button posts the small blind and acts first; the pot goes to the best hand', () => {
    const t = table([1000, 1000]);
    t.button = 1; // next button is seat 0
    deal(t, ['Ah Ad', 'Kh Kd'], '2c 7d 9s Jc 3h');
    expect(t.button).toBe(0);
    expect(t.hand.turn).toBe(0); // SB = button, first preflop
    expect(p.act(t, 1, { type: 'check' }, 1)).toBe('It is not your turn.');
    expect(p.act(t, 0, { type: 'call' }, 1)).toBe(null);
    expect(p.act(t, 1, { type: 'check' }, 2)).toBe(null); // BB's option
    expect(t.hand.street).toBe('flop');
    expect(t.hand.turn).toBe(1); // after the flop the big blind acts first heads up
    for (let k = 0; k < 3; k++) { p.act(t, 1, { type: 'check' }, 3); p.act(t, 0, { type: 'check' }, 3); }
    expect(t.hand.result.winners).toEqual([{ seat: 0, amount: 200, hand: 'Ζευγάρι' }]);
    expect(t.seats[0].stack).toBe(1100);
    expect(t.seats[1].stack).toBe(900);
  });

  it('builds side pots from what each put in', () => {
    const t = table([300, 1000, 1000]);
    t.button = 2; // button -> 0, SB 1, BB 2
    deal(t, ['Ah Ad', 'Kh Kd', 'Qh Qd'], '2c 7d 9s Jc 3h');
    expect(p.act(t, 0, { type: 'allin' }, 1)).toBe(null); // 300 all in
    expect(p.act(t, 1, { type: 'raise', to: 600 }, 1)).toBe(null);
    expect(p.act(t, 2, { type: 'call' }, 1)).toBe(null);
    // flop: 1 and 2 check it down
    for (let k = 0; k < 3; k++) { p.act(t, 1, { type: 'check' }, 2); p.act(t, 2, { type: 'check' }, 2); }
    const w = Object.fromEntries(t.hand.result.winners.map((x) => [x.seat, x.amount]));
    expect(w[0]).toBe(900); // main pot: 300 x 3
    expect(w[1]).toBe(600); // side pot: (600-300) x 2, kings beat queens
    expect(t.seats.slice(0, 3).map((s) => s.stack)).toEqual([900, 1000, 400]);
  });

  it('splits a tied pot, the odd chip to the first seat left of the button', () => {
    const t = table([1000, 1000, 1000]);
    t.button = 2;
    deal(t, ['Ah 2d', 'As 2c', '3h 4d'], 'Kc Qd Js Tc 8h'); // both make the A-high straight
    p.act(t, 0, { type: 'call' }, 1);
    p.act(t, 1, { type: 'call' }, 1);
    p.act(t, 2, { type: 'raise', to: 201 }, 1); // an odd pot
    p.act(t, 0, { type: 'call' }, 1);
    p.act(t, 1, { type: 'call' }, 1);
    for (let k = 0; k < 3; k++) for (const i of [1, 2, 0]) p.act(t, i, { type: 'check' }, 2);
    const w = Object.fromEntries(t.hand.result.winners.map((x) => [x.seat, x.amount]));
    expect(w[0] + w[1]).toBe(603);
    expect(w[1]).toBe(302); // seat 1 is first after the button (0)
    expect(w[0]).toBe(301);
  });

  it('everyone folds to a bet: no cards are shown', () => {
    const t = table([1000, 1000, 1000]);
    t.button = 2;
    deal(t, ['Ah Ad', 'Kh Kd', 'Qh Qd'], '2c 7d 9s Jc 3h');
    p.act(t, 0, { type: 'raise', to: 400 }, 1);
    p.act(t, 1, { type: 'fold' }, 1);
    p.act(t, 2, { type: 'fold' }, 1);
    expect(t.hand.result.winners[0]).toMatchObject({ seat: 0, amount: 550 });
    expect(t.hand.result.shown).toEqual({});
  });

  it('refuses short raises and chips you do not have', () => {
    const t = table([1000, 1000, 1000]);
    t.button = 2;
    deal(t, ['Ah Ad', 'Kh Kd', 'Qh Qd'], '2c 7d 9s Jc 3h');
    expect(p.act(t, 0, { type: 'raise', to: 150 }, 1)).toBe('Raise at least the last raise.');
    expect(p.act(t, 0, { type: 'raise', to: 5000 }, 1)).toBe('You do not have that many chips.');
    expect(p.act(t, 0, { type: 'check' }, 1)).toMatch(/cannot check/);
  });

  it('time runs out: you check or fold, twice in a row sits you out, and the hand moves on', () => {
    const t = table([1000, 1000]);
    t.button = 1;
    deal(t, ['Ah Ad', 'Kh Kd'], '2c 7d 9s Jc 3h', 0);
    t.seats[0].seen_ms = t.seats[1].seen_ms = 1e12;
    p.tick(t, p.TURN_MS + 1, true, () => 0); // seat 0 had to call: folds
    expect(t.hand.result.winners[0].seat).toBe(1);
    const { ended } = p.tick(t, p.TURN_MS + p.SHOW_MS + 2, true, () => 0);
    expect(ended).toHaveLength(1);
    expect(ended[0].winners[0].c).toBe(101);
    expect(t.hand.no).toBe(2); // the next hand is dealt straight away
    expect(t.seats[0].idle).toBe(1);
    // nobody moves again: the next timeouts sit seat 0 out (a timeout is not a move, so it never resets the count)
    for (let k = 0; k < 6 && !t.seats[0].out; k++) p.tick(t, t.hand.result ? t.hand.result.ended_ms + p.SHOW_MS + 1 : t.hand.deadline_ms + 1, true, () => 0);
    expect(t.seats[0].out).toBe(true);
  });

  it('players see their own cards only, until a showdown', () => {
    const t = table([1000, 1000]);
    t.button = 1;
    deal(t, ['Ah Ad', 'Kh Kd'], '2c 7d 9s Jc 3h');
    const v = p.view(t, 100, 0);
    expect(v.seats[0].cards).toEqual(cs('Ah Ad'));
    expect(v.seats[1].cards).toBe(null);
    expect(JSON.stringify(v)).not.toMatch(/deck/);
    p.act(t, 0, { type: 'call' }, 1); p.act(t, 1, { type: 'check' }, 1);
    for (let k = 0; k < 3; k++) { p.act(t, 1, { type: 'check' }, 1); p.act(t, 0, { type: 'check' }, 1); }
    expect(p.view(t, 100, 2).seats[1].cards).toEqual(cs('Kh Kd'));
  });

  it('leaving folds your hand and nobody plays alone; absent and broke players are stood up', () => {
    const t = table([1000, 1000]);
    t.button = 1;
    deal(t, ['Ah Ad', 'Kh Kd'], '2c 7d 9s Jc 3h');
    const s = p.stand(t, 0, 1);
    expect(s.stack).toBe(950);
    expect(t.hand.result.winners[0]).toMatchObject({ seat: 1, amount: 150 });
    t.seats[1].seen_ms = 0;
    const { left } = p.tick(t, p.SHOW_MS + p.IDLE_MS + 10, true);
    expect(left.map((x) => x.reason)).toEqual(['away']);
    expect(t.seats.every((x) => x === null)).toBe(true);
  });

  it('the casino closing stands everybody up between hands', () => {
    const t = table([1000, 1000]);
    t.seats.forEach((s) => { if (s) s.seen_ms = 1e12; });
    const { left } = p.tick(t, 5, false);
    expect(left.map((x) => [x.c, x.stack, x.reason])).toEqual([[100, 1000, 'closed'], [101, 1000, 'closed']]);
    expect(t.hand).toBe(null);
  });
});
