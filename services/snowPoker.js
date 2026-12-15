// Mike's Casino: Texas Hold'em between players (user 12-14), Handro dealing.
// Pure rules on a plain table object that routes/snow.js keeps in
// snow_poker_tables (one JSON row per table, locked per request), so every
// server process sees the same table. No rake: the pot goes to the winners.
// Cards are 0..51: rank = c % 13 (0 = Ace, as the blackjack table draws them), suit = floor(c / 13).
const crypto = require('crypto');

const SEATS = 6;
const TURN_MS = 25_000; // to act, then you check or fold
const SHOW_MS = 6_000; // the result stays up before the next deal
const IDLE_MS = 120_000; // no word from your browser this long: you leave at the hand's end
const OUT_AFTER = 2; // timeouts in a row sit you out
// Stakes from a million to a quadrillion, the big blind of each table (user 12-15: this
// ladder, no table under a million). A table's row keeps the stakes it was made with until
// it is empty (routes/snow.js lockTable), so a change never moves stakes under a seated player.
const TABLES = [
  { id: 1, name: 'Το Καταφύγιο', bb: 1e6 },
  { id: 2, name: 'Η Σάλα', bb: 5e8 },
  { id: 3, name: 'Το Δωμάτιο των Giovanni', bb: 1e9 },
  { id: 4, name: 'Η Κρύπτη', bb: 5e11 },
  { id: 5, name: 'Το Ελύσιο', bb: 5e13 },
  { id: 6, name: 'Το Τραπέζι του Mike', bb: 1e15 },
];
const GAME = 'poker'; // snow_casino_bets.game of a cash-out
const STAT = 'poker_hands';
const SEQ_FREE = [];
const MIN_BUYIN_BB = 20;
const HAND_NAMES = ['Ψηλό φύλλο', 'Ζευγάρι', 'Δύο ζευγάρια', 'Τρία ίδια', 'Κέντα', 'Χρώμα', 'Φουλ', 'Καρέ', 'Κέντα χρώμα'];

const rnd = (n) => crypto.randomInt(n);
const rankOf = (c) => (c % 13 === 0 ? 14 : (c % 13) + 1); // Ace high
const suitOf = (c) => Math.floor(c / 13);

function newTable(def) {
  return { id: def.id, name: def.name, bb: def.bb, sb: def.bb / 2, seats: Array(SEATS).fill(null), button: -1, hand_no: 0, seq: 0, hand: null };
}

function shuffle(r = rnd) {
  const d = Array.from({ length: 52 }, (_, i) => i);
  for (let i = 51; i > 0; i--) { const j = r(i + 1); [d[i], d[j]] = [d[j], d[i]]; }
  return d;
}

// ── hand strength: a number, bigger is better; equal numbers split
function score5(cards) {
  const rs = cards.map(rankOf).sort((a, b) => b - a);
  const flush = cards.every((c) => suitOf(c) === suitOf(cards[0]));
  const uniq = [...new Set(rs)];
  let straightHigh = 0;
  if (uniq.length === 5) {
    if (rs[0] - rs[4] === 4) straightHigh = rs[0];
    else if (rs[0] === 14 && rs[1] === 5) straightHigh = 5; // A-2-3-4-5, the wheel
  }
  const counts = uniq.map((r) => [rs.filter((x) => x === r).length, r]).sort((a, b) => b[0] - a[0] || b[1] - a[1]);
  const kick = counts.map(([, r]) => r);
  let cat;
  if (straightHigh && flush) cat = 8;
  else if (counts[0][0] === 4) cat = 7;
  else if (counts[0][0] === 3 && counts[1][0] === 2) cat = 6;
  else if (flush) cat = 5;
  else if (straightHigh) cat = 4;
  else if (counts[0][0] === 3) cat = 3;
  else if (counts[0][0] === 2 && counts[1][0] === 2) cat = 2;
  else if (counts[0][0] === 2) cat = 1;
  else cat = 0;
  const ks = straightHigh ? [straightHigh] : kick;
  return ks.concat([0, 0, 0, 0, 0]).slice(0, 5).reduce((t, k) => t * 15 + k, cat);
}
// best five of five, six or seven
function best(cards) {
  let top = -1;
  const pick = (from, chosen) => {
    if (chosen.length === 5) { top = Math.max(top, score5(chosen)); return; }
    for (let i = from; i <= cards.length - (5 - chosen.length); i++) pick(i + 1, [...chosen, cards[i]]);
  };
  if (cards.length >= 5) pick(0, []);
  return { score: top, name: top < 0 ? '' : HAND_NAMES[Math.floor(top / 15 ** 5)] };
}

// ── seats
const seated = (t) => t.seats.map((s, i) => (s ? i : -1)).filter((i) => i >= 0);
const nextFrom = (t, from, ok) => {
  for (let k = 1; k <= SEATS; k++) { const i = (from + k + SEATS) % SEATS; if (ok(i)) return i; }
  return -1;
};

function sit(t, seat, who, now) {
  if (!Number.isInteger(seat) || seat < 0 || seat >= SEATS) return 'No such seat.';
  if (t.seats[seat]) return 'That seat is taken.';
  if (t.seats.some((s) => s && s.c === who.c)) return 'You are already at this table.';
  if (!(who.stack >= t.bb * MIN_BUYIN_BB)) return `Sit down with at least ${MIN_BUYIN_BB} big blinds.`;
  t.seats[seat] = { c: who.c, name: who.name, stack: Math.floor(who.stack), buyin: Math.floor(who.stack), sat_ms: now, seen_ms: now, out: false, idle: 0, hands: 0, won: 0, sess: who.sess ?? null };
  t.seq++;
  return null;
}

// ── a hand
function startHand(t, now, r = rnd) {
  const can = (i) => t.seats[i] && !t.seats[i].out && t.seats[i].stack > 0;
  const ids = seated(t).filter(can);
  if (ids.length < 2) return false;
  t.button = nextFrom(t, t.button, can);
  const heads = ids.length === 2;
  const sbSeat = heads ? t.button : nextFrom(t, t.button, can);
  const bbSeat = nextFrom(t, sbSeat, can);
  const deck = shuffle(r);
  const players = {};
  for (const i of ids) {
    players[i] = { c: t.seats[i].c, hole: [deck.pop(), deck.pop()], bet: 0, total: 0, folded: false, allin: false, acted: false, start: t.seats[i].stack };
    t.seats[i].hands++;
  }
  t.hand_no++;
  t.hand = { no: t.hand_no, started_ms: now, deck, board: [], players, street: 'preflop', cur_bet: 0, min_raise: t.bb, turn: -1, deadline_ms: 0, actions: [], result: null, sb: sbSeat, bbs: bbSeat };
  pay(t, sbSeat, t.sb);
  pay(t, bbSeat, t.bb);
  t.hand.cur_bet = t.bb;
  t.hand.actions.push(['preflop', sbSeat, 'sb', players[sbSeat].bet, now], ['preflop', bbSeat, 'bb', players[bbSeat].bet, now]);
  t.hand.turn = bbSeat; // the next to act is after the big blind
  advance(t, now, r);
  t.seq++;
  return true;
}

function pay(t, i, amount) {
  const p = t.hand.players[i];
  const a = Math.min(Math.floor(amount), t.seats[i].stack);
  t.seats[i].stack -= a;
  p.bet += a;
  p.total += a;
  if (t.seats[i].stack === 0) p.allin = true;
  return a;
}

const live = (h) => Object.keys(h.players).map(Number).filter((i) => !h.players[i].folded);
const toAct = (h) => live(h).filter((i) => !h.players[i].allin && (!h.players[i].acted || h.players[i].bet < h.cur_bet));

// the next player, the next street, or the showdown
function advance(t, now, r = rnd) {
  const h = t.hand;
  if (live(h).length === 1) return finish(t, now);
  const waiting = toAct(h);
  if (waiting.length) {
    const ids = Object.keys(h.players).map(Number);
    h.turn = nextFrom(t, h.turn, (i) => ids.includes(i) && waiting.includes(i));
    h.deadline_ms = now + TURN_MS;
    return;
  }
  // the street is over
  for (const i of live(h)) { h.players[i].bet = 0; h.players[i].acted = false; }
  h.cur_bet = 0;
  h.min_raise = t.bb;
  const deal = (n) => { h.deck.pop(); for (let k = 0; k < n; k++) h.board.push(h.deck.pop()); }; // burn one
  const order = ['preflop', 'flop', 'turn', 'river'];
  const able = live(h).filter((i) => !h.players[i].allin);
  if (h.street === 'river' || able.length <= 1) {
    while (h.board.length < 5) deal(h.board.length === 0 ? 3 : 1); // all in: run it out
    return finish(t, now);
  }
  h.street = order[order.indexOf(h.street) + 1];
  deal(h.street === 'flop' ? 3 : 1);
  h.turn = t.button;
  advance(t, now, r);
}

// what a player may do now: { call, min_to, max_to } or null
function options(t, i) {
  const h = t.hand;
  if (!h || h.result || h.turn !== i) return null;
  const p = h.players[i];
  const stack = t.seats[i].stack;
  const call = Math.min(h.cur_bet - p.bet, stack);
  return { call, min_to: Math.min(h.cur_bet + Math.max(h.min_raise, t.bb), p.bet + stack), max_to: p.bet + stack };
}

// fold | check | call | raise (to) | allin
function act(t, i, move, now, r = rnd) {
  const h = t.hand;
  const o = options(t, i);
  if (!o) return 'It is not your turn.';
  const p = h.players[i];
  const kind = move?.type;
  if (kind === 'fold') p.folded = true;
  else if (kind === 'check') { if (o.call > 0) return 'You cannot check: there is a bet to call.'; }
  else if (kind === 'call') { if (o.call <= 0) return 'Nothing to call: check.'; pay(t, i, o.call); }
  else if (kind === 'raise' || kind === 'allin') {
    const to = kind === 'allin' ? o.max_to : Math.floor(Number(move.to));
    if (!Number.isFinite(to) || to > o.max_to) return 'You do not have that many chips.';
    if (to < o.min_to && to < o.max_to) return 'Raise at least the last raise.';
    if (to <= h.cur_bet) { if (kind !== 'allin') return 'Raise above the current bet.'; pay(t, i, to - p.bet); }
    else {
      const by = to - h.cur_bet;
      pay(t, i, to - p.bet);
      if (by >= h.min_raise) h.min_raise = by;
      h.cur_bet = to;
      for (const k of live(h)) if (k !== i) h.players[k].acted = false; // everyone answers the raise
    }
  } else return 'Unknown move.';
  p.acted = true;
  t.seats[i].idle = 0;
  h.actions.push([h.street, i, kind, kind === 'fold' || kind === 'check' ? 0 : p.bet, now]);
  t.seq++;
  advance(t, now, r);
  return null;
}

// side pots from what each put in; split ties, the odd chip to the first seat left of the button
function finish(t, now) {
  const h = t.hand;
  const ids = Object.keys(h.players).map(Number);
  const inPlay = live(h);
  const show = inPlay.length > 1;
  const sc = {};
  for (const i of inPlay) sc[i] = show ? best([...h.players[i].hole, ...h.board]) : { score: 0, name: '' };
  const levels = [...new Set(ids.map((i) => h.players[i].total))].filter((x) => x > 0).sort((a, b) => a - b);
  const won = {};
  let prev = 0;
  for (const lv of levels) {
    const part = ids.reduce((s, i) => s + Math.min(h.players[i].total, lv) - Math.min(h.players[i].total, prev), 0);
    const elig = inPlay.filter((i) => h.players[i].total >= lv);
    prev = lv;
    if (!part) continue;
    const pool = elig.length ? elig : inPlay; // nobody left at this level: back to those still in
    const top = Math.max(...pool.map((i) => sc[i].score));
    const winners = pool.filter((i) => sc[i].score === top);
    const each = Math.floor(part / winners.length);
    let odd = part - each * winners.length;
    const ordered = [];
    for (let k = 1; k <= SEATS; k++) { const s = (t.button + k) % SEATS; if (winners.includes(s)) ordered.push(s); }
    for (const w of ordered) { won[w] = (won[w] || 0) + each + (odd > 0 ? 1 : 0); if (odd > 0) odd--; }
  }
  for (const [i, a] of Object.entries(won)) {
    const s = t.seats[i];
    if (s && s.c === h.players[i].c) { s.stack += a; s.won += a; }
  }
  h.result = {
    ended_ms: now,
    pot: ids.reduce((s, i) => s + h.players[i].total, 0),
    winners: Object.entries(won).map(([i, a]) => ({ seat: Number(i), amount: a, hand: sc[i]?.name || '' })),
    shown: show ? Object.fromEntries(inPlay.map((i) => [i, { hole: h.players[i].hole, hand: sc[i].name }])) : {},
  };
  h.street = 'done';
  h.turn = -1;
  t.seq++;
}

// The record of a finished hand, for snow_poker_hands.
function handRecord(t) {
  const h = t.hand;
  return {
    table: t.id, no: h.no, started_ms: h.started_ms, ended_ms: h.result.ended_ms, pot: h.result.pot, board: h.board,
    players: Object.entries(h.players).map(([i, p]) => ({ seat: Number(i), c: p.c, start: p.start, put: p.total, hole: p.hole, folded: p.folded })),
    winners: h.result.winners.map((w) => ({ ...w, c: h.players[w.seat].c })),
    actions: h.actions,
  };
}

// Leaving: fold what is in play, take your stack off the table. Returns the seat.
function stand(t, i, now, r = rnd) {
  const s = t.seats[i];
  if (!s) return null;
  const h = t.hand;
  if (h && !h.result && h.players[i] && !h.players[i].folded) {
    h.players[i].folded = true;
    h.actions.push([h.street, i, 'leave', 0, now]);
    if (h.turn === i || live(h).length === 1) advance(t, now, r);
  }
  t.seats[i] = null;
  t.seq++;
  return s;
}

// Time passes on every request: timeouts act for you, finished hands clear,
// absent and broke players leave, and the next hand is dealt. Returns
// { ended: [hand records], left: [seats] } for the route to log and pay out.
function tick(t, now, open, r = rnd) {
  const ended = [];
  const left = [];
  for (let guard = 0; guard < 20; guard++) {
    const h = t.hand;
    if (h && !h.result && now >= h.deadline_ms) {
      const i = h.turn;
      const o = options(t, i);
      const s = t.seats[i];
      const idle = s ? s.idle : 0; // act() below resets it, as a real move should; a timeout is not one
      act(t, i, { type: o && o.call > 0 ? 'fold' : 'check' }, h.deadline_ms, r);
      if (s) { s.idle = idle + 1; if (s.idle >= OUT_AFTER) s.out = true; }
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
        if (!open || s.stack <= 0 || now - s.seen_ms > IDLE_MS) left.push({ ...stand(t, i, now, r), reason: !open ? 'closed' : s.stack <= 0 ? 'broke' : 'away' });
      }
      if (open && startHand(t, now, r)) continue;
    }
    break;
  }
  return { ended, left };
}

// What one player may see: their own cards, and the others' only at a showdown.
function view(t, c, now) {
  const h = t.hand;
  const me = t.seats.findIndex((s) => s && s.c === c);
  return {
    id: t.id, name: t.name, bb: t.bb, sb: t.sb, seq: t.seq, hand_no: t.hand_no, button: t.button, me, min_buyin: t.bb * MIN_BUYIN_BB,
    seats: t.seats.map((s, i) => s && {
      name: s.name, stack: s.stack, out: s.out, me: i === me,
      bet: h?.players[i]?.bet || 0, folded: !!h?.players[i]?.folded, allin: !!h?.players[i]?.allin, in_hand: !!h?.players[i],
      cards: h?.players[i] ? (i === me ? h.players[i].hole : h.result?.shown[i]?.hole || null) : null,
    }),
    hand: h && {
      no: h.no, street: h.street, board: h.board, turn: h.turn, deadline_ms: h.deadline_ms, cur_bet: h.cur_bet,
      pot: Object.values(h.players).reduce((s, p) => s + p.total, 0), sb_seat: h.sb, bb_seat: h.bbs,
      options: me >= 0 ? options(t, me) : null,
      result: h.result && { winners: h.result.winners.map((w) => ({ ...w, name: t.seats[w.seat]?.name || '' })), shown: h.result.shown, pot: h.result.pot },
      mine: me >= 0 && h.players[me] && !h.result ? best([...h.players[me].hole, ...h.board]).name : null,
    },
    now,
  };
}

module.exports = {
  SEATS, TURN_MS, SHOW_MS, IDLE_MS, TABLES, MIN_BUYIN_BB, HAND_NAMES, GAME, STAT, SEQ_FREE,
  newTable, shuffle, score5, best, sit, startHand, act, options, stand, tick, view, handRecord,
};
