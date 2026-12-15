// Mike's Casino: blackjack at shared tables (user 12-15). Several players, each
// with their own hand, against one dealer hand, Handro dealing; the solo table
// (snowCasino.js bjDeal/bjAct, stats.bj) stays as it is. Same rules as solo:
// blackjack pays 3:2, he stands on 17, insurance under an Ace (2:1), one split
// of a first pair (split Aces take one card each), double on two cards.
// Pure rules on a plain table object that routes/snow.js keeps in
// snow_poker_tables beside the poker tables (ids from 101), with the same
// interface as snowPoker.js: newTable, sit, stand, act, tick, view, handRecord.
// Chips: you buy in from your snow and bet from your stack; the route pays the
// stack back when you stand up.
const crypto = require('crypto');
const { handValue, isBlackjack } = require('./snowCasino');

const SEATS = 5;
const BET_MS = 12_000; // after the first bet, the others have this long to bet
const INS_MS = 10_000; // to answer insurance
const TURN_MS = 20_000; // to play a hand, then you stand
const SHOW_MS = 6_000; // the result stays up before the next round
const IDLE_MS = 120_000; // no word from your browser this long: you leave between rounds
const OUT_AFTER = 3; // rounds dealt without your bet, or turns timed out, in a row: you sit out
const MIN_BUYIN = 10; // in minimum bets
const GAME = 'blackjack'; // snow_casino_bets.game of a cash-out
const STAT = 'bj_rounds';
const SEQ_FREE = ['bet', 'insure', 'noinsure']; // moves that need no seq (the table moves on as others bet)
// the same stakes ladder as the poker tables: the minimum bet
const TABLES = [
  { id: 101, name: 'Το Μπαρ', min: 1e6 },
  { id: 102, name: 'Η Βεράντα', min: 5e8 },
  { id: 103, name: 'Το Σαλόνι', min: 1e9 },
  { id: 104, name: 'Η Βιβλιοθήκη', min: 5e11 },
  { id: 105, name: 'Η Στοά', min: 5e13 },
  { id: 106, name: 'Το Τραπέζι του Handro', min: 1e15 },
];

const rnd = (n) => crypto.randomInt(n);
const card = (r = rnd) => r(52);
const tenValue = (c) => Math.min(10, (c % 13) + 1);

function newTable(def) {
  return { id: def.id, name: def.name, min: def.min, bb: def.min, seats: Array(SEATS).fill(null), hand_no: 0, seq: 0, hand: null, bet_until: 0 };
}
const seated = (t) => t.seats.map((s, i) => (s ? i : -1)).filter((i) => i >= 0);

function sit(t, seat, who, now) {
  if (!Number.isInteger(seat) || seat < 0 || seat >= SEATS) return 'No such seat.';
  if (t.seats[seat]) return 'That seat is taken.';
  if (t.seats.some((s) => s && s.c === who.c)) return 'You are already at this table.';
  if (!(who.stack >= t.min * MIN_BUYIN)) return `Sit down with at least ${MIN_BUYIN} minimum bets.`;
  t.seats[seat] = { c: who.c, name: who.name, stack: Math.floor(who.stack), buyin: Math.floor(who.stack), bet: 0, sat_ms: now, seen_ms: now, out: false, idle: 0, hands: 0, won: 0, sess: who.sess ?? null };
  t.seq++;
  return null;
}

// ── a round
const players = (h) => Object.keys(h.players).map(Number);
const canSplit = (p) => p.hands.length === 1 && p.hands[0].c.length === 2 && tenValue(p.hands[0].c[0]) === tenValue(p.hands[0].c[1]);
const canDouble = (p) => p.hands[p.at]?.c.length === 2 && !p.hands[p.at].aces;
const natural = (p, h0) => p.hands.length === 1 && isBlackjack(h0.c);

function deal(t, now, r = rnd) {
  const ids = seated(t).filter((i) => t.seats[i].bet > 0);
  if (!ids.length) return false;
  t.hand_no++;
  const ps = {};
  for (const i of ids) {
    const s = t.seats[i];
    ps[i] = { c: s.c, bet: s.bet, hands: [{ c: [card(r), card(r)], bet: s.bet }], at: 0, ins: null, put: s.bet };
    s.bet = 0;
    s.hands++;
    s.idle = 0;
  }
  for (const i of seated(t)) if (!ps[i] && !t.seats[i].out && ++t.seats[i].idle >= OUT_AFTER) t.seats[i].out = true; // sat through a round without a bet
  const d = [card(r), card(r)];
  t.hand = { no: t.hand_no, started_ms: now, d, players: ps, phase: 'play', turn: -1, deadline_ms: 0, result: null, actions: [] };
  t.bet_until = 0;
  if (d[0] % 13 === 0) { t.hand.phase = 'insure'; t.hand.deadline_ms = now + INS_MS; } // an Ace up: insurance first
  else peek(t, now, r);
  t.seq++;
  return true;
}

// he looks under an Ace or a ten: his blackjack ends the round for everyone
function peek(t, now, r) {
  const h = t.hand;
  h.phase = 'play';
  for (const i of players(h)) if (h.players[i].ins == null) h.players[i].ins = 0;
  if (isBlackjack(h.d)) return finish(t, now, r, false);
  for (const i of players(h)) { const p = h.players[i]; if (natural(p, p.hands[0])) p.hands[0].done = true; }
  return next(t, now, r);
}

// the next hand to play, in seat order; none left: he plays, the round ends
function next(t, now, r) {
  const h = t.hand;
  for (const i of players(h)) {
    const p = h.players[i];
    while (p.at < p.hands.length && (p.hands[p.at].done || handValue(p.hands[p.at].c) >= 21)) { p.hands[p.at].done = true; p.at++; }
    if (p.at < p.hands.length) { h.turn = i; h.deadline_ms = now + TURN_MS; return; }
  }
  h.turn = -1;
  const live = players(h).some((i) => h.players[i].hands.some((x, k, all) => handValue(x.c) <= 21 && !(all.length === 1 && isBlackjack(x.c))));
  finish(t, now, r, live);
}

function finish(t, now, r, dealerPlays) {
  const h = t.hand;
  if (dealerPlays) while (handValue(h.d) < 17) h.d.push(card(r));
  const dv = handValue(h.d);
  const dbj = isBlackjack(h.d);
  const nets = {};
  for (const i of players(h)) {
    const p = h.players[i];
    const lone = p.hands.length === 1;
    let payout = p.ins && dbj ? p.ins * 3 : 0;
    for (const x of p.hands) {
      const pv = handValue(x.c);
      const pbj = lone && isBlackjack(x.c);
      x.x = pbj ? (dbj ? 1 : 2.5) : dbj || pv > 21 ? 0 : dv > 21 || pv > dv ? 2 : pv === dv ? 1 : 0;
      x.done = true;
      payout += x.bet * (x.dbl ? 2 : 1) * x.x;
    }
    p.payout = payout;
    nets[i] = payout - p.put;
    const s = t.seats[i];
    if (s && s.c === p.c) { s.stack += payout; s.won += payout - p.put; }
  }
  h.phase = 'done';
  h.turn = -1;
  h.result = { ended_ms: now, dv, dbj, nets };
  t.seq++;
}

// what player i may do now
function options(t, i) {
  const h = t.hand;
  const s = t.seats[i];
  if (!s) return null;
  if (!h) return s.bet || s.stack < t.min ? null : { bet: { min: t.min, max: s.stack } }; // sitting out, a bet brings you back
  const p = h.players[i];
  if (!p || h.result) return null;
  if (h.phase === 'insure') return p.ins == null ? { insure: p.bet / 2 } : null;
  if (h.turn !== i) return null;
  const x = p.hands[p.at];
  return { hit: !x.aces, stand: true, double: canDouble(p) && s.stack >= x.bet, split: canSplit(p) && s.stack >= x.bet, cost: x.bet };
}

// bet (amount) | insure | noinsure | hit | stand | double | split
function act(t, i, move, now, r = rnd) {
  const s = t.seats[i];
  const kind = move?.type;
  const o = options(t, i);
  if (!o) return t.hand ? 'Not your move.' : 'Wait for the round to end.';
  if (kind === 'bet') {
    if (!o.bet) return 'Not now.';
    const a = Math.floor(Number(move.amount));
    if (!Number.isFinite(a) || a < t.min) return 'Bet at least the table minimum.';
    if (a > s.stack) return 'You do not have that many chips.';
    s.stack -= a;
    s.bet = a;
    s.idle = 0;
    s.out = false;
    if (!t.bet_until) t.bet_until = now + BET_MS;
    t.seq++;
    // everyone who can bet has: no need to wait
    if (seated(t).every((k) => t.seats[k].bet > 0 || t.seats[k].out || t.seats[k].stack < t.min)) deal(t, now, r);
    return null;
  }
  const h = t.hand;
  const p = h.players[i];
  h.actions.push([i, kind, now]);
  if (kind === 'insure' || kind === 'noinsure') {
    if (!o.insure) return 'Not now.';
    if (kind === 'insure') {
      if (s.stack < p.bet / 2) return 'Not enough chips for insurance.';
      s.stack -= p.bet / 2; p.ins = p.bet / 2; p.put += p.ins;
    } else p.ins = 0;
    t.seq++;
    if (players(h).every((k) => h.players[k].ins != null)) peek(t, now, r);
    return null;
  }
  if (o.stand !== true) return 'Not your move.';
  const x = p.hands[p.at];
  if (kind === 'hit') {
    if (!o.hit) return 'Split Aces take one card.';
    x.c.push(card(r));
    if (handValue(x.c) >= 21) x.done = true;
  } else if (kind === 'stand') x.done = true;
  else if (kind === 'double') {
    if (!o.double) return canDouble(p) ? 'Not enough chips to double.' : 'You can only double on two cards.';
    s.stack -= x.bet; p.put += x.bet;
    x.c.push(card(r)); x.dbl = true; x.done = true;
  } else if (kind === 'split') {
    if (!o.split) return canSplit(p) ? 'Not enough chips to split.' : 'Only a first pair splits, once.';
    s.stack -= x.bet; p.put += x.bet;
    const aces = x.c[0] % 13 === 0;
    p.hands = [{ c: [x.c[0], card(r)], bet: x.bet, aces }, { c: [x.c[1], card(r)], bet: x.bet, aces }];
    p.at = 0;
    if (aces) p.hands.forEach((y) => { y.done = true; });
  } else return 'Unknown move.';
  s.idle = 0;
  t.seq++;
  next(t, now, r);
  return null;
}

// The record of a finished round, for snow_poker_hands (board = the dealer's cards).
function handRecord(t) {
  const h = t.hand;
  return {
    table: t.id, no: h.no, started_ms: h.started_ms, ended_ms: h.result.ended_ms, board: h.d,
    pot: players(h).reduce((a, i) => a + h.players[i].put, 0),
    players: players(h).map((i) => ({ seat: i, c: h.players[i].c, put: h.players[i].put, ins: h.players[i].ins, hands: h.players[i].hands })),
    winners: players(h).map((i) => ({ seat: i, c: h.players[i].c, amount: h.result.nets[i] })),
    actions: h.actions,
  };
}

// Leaving: between rounds only (the route refuses it mid-round); a bet not yet dealt comes back.
function stand(t, i) {
  const s = t.seats[i];
  if (!s) return null;
  if (t.hand && !t.hand.result && t.hand.players[i]) return null;
  s.stack += s.bet;
  s.bet = 0;
  t.seats[i] = null;
  t.seq++;
  return s;
}

// Time passes on every request: timeouts play for you, finished rounds clear,
// the absent and the broke leave, and the bets close. Returns
// { ended: [round records], left: [seats] } for the route to log and pay out.
function tick(t, now, open, r = rnd) {
  const ended = [];
  const left = [];
  for (let guard = 0; guard < 30; guard++) {
    const h = t.hand;
    if (h && !h.result && h.deadline_ms && now >= h.deadline_ms) {
      if (h.phase === 'insure') { for (const i of players(h)) if (h.players[i].ins == null) h.players[i].ins = 0; peek(t, h.deadline_ms, r); }
      else {
        const i = h.turn;
        const s = t.seats[i];
        const idle = s ? s.idle : 0;
        act(t, i, { type: 'stand' }, h.deadline_ms, r);
        if (s) { s.idle = idle + 1; if (s.idle >= OUT_AFTER) s.out = true; }
      }
      t.seq++;
      continue;
    }
    if (h && h.result && now >= h.result.ended_ms + SHOW_MS) {
      ended.push(handRecord(t));
      t.hand = null;
      t.seq++;
      continue;
    }
    if (!t.hand) {
      for (const i of seated(t)) {
        const s = t.seats[i];
        const broke = s.stack + s.bet < t.min;
        if (!open || broke || now - s.seen_ms > IDLE_MS) left.push({ ...stand(t, i), reason: !open ? 'closed' : broke ? 'broke' : 'away' });
      }
      if (open && t.bet_until && now >= t.bet_until && deal(t, now, r)) continue;
      if (!seated(t).some((i) => t.seats[i].bet > 0)) t.bet_until = 0;
    }
    break;
  }
  return { ended, left };
}

// What one player may see: everyone's cards (blackjack is played face up), the dealer's hole card only at the end.
function view(t, c, now) {
  const h = t.hand;
  const me = t.seats.findIndex((s) => s && s.c === c);
  return {
    kind: 'blackjack', id: t.id, name: t.name, min: t.min, seq: t.seq, hand_no: t.hand_no, me, min_buyin: t.min * MIN_BUYIN, bet_until: t.bet_until,
    seats: t.seats.map((s, i) => s && {
      name: s.name, stack: s.stack, bet: s.bet, out: s.out, me: i === me,
      in_hand: !!h?.players[i],
      hands: h?.players[i] ? h.players[i].hands.map((x) => ({ c: x.c, bet: x.bet, dbl: !!x.dbl, pv: handValue(x.c), done: !!x.done, ...(x.x != null ? { x: x.x } : {}) })) : null,
      at: h?.players[i]?.at ?? 0, ins: h?.players[i]?.ins ?? null,
      net: h?.result ? h.result.nets[i] ?? null : null,
    }),
    hand: h && {
      no: h.no, phase: h.phase, turn: h.turn, deadline_ms: h.deadline_ms,
      d: h.result ? h.d : [h.d[0]], dv: h.result ? h.result.dv : null, dbj: h.result ? h.result.dbj : false,
      result: !!h.result,
    },
    options: me >= 0 ? options(t, me) : null,
    now,
  };
}

module.exports = {
  SEATS, BET_MS, INS_MS, TURN_MS, SHOW_MS, IDLE_MS, MIN_BUYIN, TABLES, GAME, STAT, SEQ_FREE,
  newTable, sit, deal, act, options, stand, tick, view, handRecord,
};
