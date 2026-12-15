// services/snowCasino.js
//
// Mike's Casino (Πάρνηθα): the snow game's gambling tab, open only on the days
// listed in app_settings snow_casino_days (Athens dates, edited from Admin >
// Snow and the admin Calendar). Players bet the snow they hold (balance), no
// cap; a win adds the net to total snow (the board, Diablerie) and a loss takes
// it off total too (never below 0): user's rule 12-14, real swings both ways.
// Every throw is the server's (crypto), the browser only says what was bet on.
// Pure rules here; routes/snow.js settles them inside withRow.
const crypto = require('crypto');

const rnd = (n) => crypto.randomInt(n); // 0..n-1

const MIN_BET = 10;

// ── Slots: three reels, one line. Three of a kind pays x3 (total return, stake
// included); `special` pays on one or two anywhere; `group` pays on three of one
// kind of Discipline. Exact return ~97.6% (clans) / ~96.6% (disciplines),
// checked in tests/snowCasino.test.js.
const SLOTS = {
  clans: {
    name: 'Οι Φυλές', special: 'gangrel', one: 2, two: 12,
    syms: [
      { id: 'brujah', name: 'Brujah', w: 7, x3: 15 },
      { id: 'toreador', name: 'Toreador', w: 7, x3: 15 },
      { id: 'ventrue', name: 'Ventrue', w: 6, x3: 25 },
      { id: 'nosferatu', name: 'Nosferatu', w: 6, x3: 25 },
      { id: 'malkavian', name: 'Malkavian', w: 5, x3: 40 },
      { id: 'tremere', name: 'Tremere', w: 5, x3: 40 },
      { id: 'lasombra', name: 'Lasombra', w: 4, x3: 60 },
      { id: 'hecata', name: 'Hecata', w: 4, x3: 60 },
      { id: 'gangrel', name: 'Gangrel (του Πρίγκιπα)', w: 3, x3: 500 }, // the Prince is Gangrel
    ],
  },
  disciplines: {
    name: 'Οι Πειθαρχίες', special: 'sorcery', one: 1, two: 10, group: 3,
    syms: [
      { id: 'celerity', name: 'Celerity', g: 'physical', w: 6, x3: 20 },
      { id: 'fortitude', name: 'Fortitude', g: 'physical', w: 6, x3: 20 },
      { id: 'potence', name: 'Potence', g: 'physical', w: 6, x3: 20 },
      { id: 'auspex', name: 'Auspex', g: 'mental', w: 5, x3: 30 },
      { id: 'dominate', name: 'Dominate', g: 'mental', w: 5, x3: 30 },
      { id: 'obfuscate', name: 'Obfuscate', g: 'mental', w: 5, x3: 30 },
      { id: 'presence', name: 'Presence', g: 'social', w: 4, x3: 50 },
      { id: 'animalism', name: 'Animalism', g: 'social', w: 4, x3: 50 },
      { id: 'protean', name: 'Protean', g: 'social', w: 4, x3: 50 },
      { id: 'sorcery', name: 'Blood Sorcery', g: 'sorcery', w: 3, x3: 500 },
    ],
  },
};

function slotPay(m, reels) {
  const [a, b, c] = reels.map((id) => m.syms.find((x) => x.id === id));
  if (a.id === b.id && b.id === c.id) return a.x3;
  if (m.group && a.g === b.g && b.g === c.g) return m.group;
  const sp = [a, b, c].filter((x) => x.id === m.special).length;
  return sp === 2 ? m.two : sp === 1 ? m.one : 0;
}
function spinReel(m, r = rnd) {
  let n = r(m.syms.reduce((t, x) => t + x.w, 0));
  for (const x of m.syms) { if (n < x.w) return x.id; n -= x.w; }
  return m.syms[0].id;
}
function playSlots(machine, r = rnd) {
  const m = SLOTS[machine];
  const reels = [spinReel(m, r), spinReel(m, r), spinReel(m, r)];
  return { reels, x: slotPay(m, reels) };
}

// ── Roulette, European (one zero). Any number of bets on one spin (user 12-14).
const RED = new Set([1, 3, 5, 7, 9, 12, 14, 16, 18, 19, 21, 23, 25, 27, 30, 32, 34, 36]);
const ROULETTE_BETS = {
  red: { x: 2, wins: (n) => RED.has(n) },
  black: { x: 2, wins: (n) => n > 0 && !RED.has(n) },
  odd: { x: 2, wins: (n) => n > 0 && n % 2 === 1 },
  even: { x: 2, wins: (n) => n > 0 && n % 2 === 0 },
  low: { x: 2, wins: (n) => n >= 1 && n <= 18 },
  high: { x: 2, wins: (n) => n >= 19 },
  dozen1: { x: 3, wins: (n) => n >= 1 && n <= 12 },
  dozen2: { x: 3, wins: (n) => n >= 13 && n <= 24 },
  dozen3: { x: 3, wins: (n) => n >= 25 },
  col1: { x: 3, wins: (n) => n > 0 && n % 3 === 1 },
  col2: { x: 3, wins: (n) => n > 0 && n % 3 === 2 },
  col3: { x: 3, wins: (n) => n > 0 && n % 3 === 0 },
};
// Inside bets on the lines between numbers (user 12-14): split, street, corner,
// six line, and with the zero the two trios and the first four. Key = the
// numbers covered, ascending, joined by '-' ("1-2", "0-2-3", "31-32-33-34-35-36").
// A bet on k numbers returns 36/k (stake included): 18, 12, 9, 6, same 36/37 as a straight.
const INSIDE = (() => {
  const s = new Set();
  const add = (...ns) => s.add(ns.join('-'));
  for (let n = 1; n <= 36; n++) {
    if (n % 3 !== 0) add(n, n + 1); // side by side in a row
    if (n <= 33) add(n, n + 3); // one above the other in a column
    if (n % 3 === 1) add(n, n + 1, n + 2); // street
    if (n % 3 !== 0 && n <= 32) add(n, n + 1, n + 3, n + 4); // corner
    if (n % 3 === 1 && n <= 31) add(n, n + 1, n + 2, n + 3, n + 4, n + 5); // six line
  }
  add(0, 1); add(0, 2); add(0, 3); add(0, 1, 2); add(0, 2, 3); add(0, 1, 2, 3);
  return s;
})();
// pick: one of ROULETTE_BETS, a number 0..36 (straight up, x36), or an INSIDE key
function validRoulettePick(pick) {
  if (typeof pick === 'string' && Object.hasOwn(ROULETTE_BETS, pick)) return pick;
  if (typeof pick === 'string' && /^\d{1,2}(-\d{1,2}){1,5}$/.test(pick)) {
    const key = pick.split('-').map(Number).sort((a, b) => a - b).join('-');
    return INSIDE.has(key) ? key : null;
  }
  const n = Number(pick);
  return Number.isInteger(n) && n >= 0 && n <= 36 ? n : null;
}
function rouletteX(pick, n) {
  if (typeof pick === 'number') return n === pick ? 36 : 0;
  if (INSIDE.has(pick)) { const ns = pick.split('-').map(Number); return ns.includes(n) ? 36 / ns.length : 0; }
  return ROULETTE_BETS[pick].wins(n) ? ROULETTE_BETS[pick].x : 0;
}
// [{ pick, bet }] -> the same list, chips on one spot merged; null if any spot or chip is bad.
// At most every spot on the table (37 numbers, 12 outside, the inside bets).
function rouletteBets(list, minBet = MIN_BET) {
  if (!Array.isArray(list) || !list.length || list.length > 49 + INSIDE.size) return null;
  const by = new Map();
  for (const x of list) {
    const pick = validRoulettePick(x?.pick);
    const bet = Number(x?.bet);
    if (pick == null || !Number.isFinite(bet) || bet < minBet) return null;
    by.set(pick, (by.get(pick) || 0) + bet);
  }
  return [...by].map(([pick, bet]) => ({ pick, bet }));
}
// one ball for every bet; payout is the total back (stakes of winning bets included)
function rouletteLines(bets, n) {
  const lines = bets.map((b) => ({ ...b, x: rouletteX(b.pick, n) }));
  return { n, color: n === 0 ? 'green' : RED.has(n) ? 'red' : 'black', bets: lines, payout: lines.reduce((t, b) => t + b.bet * b.x, 0) };
}
const rouletteSpin = (r = rnd) => r(37);
const playRoulette = (bets, r = rnd) => rouletteLines(bets, rouletteSpin(r));

// ── Ο Τροχός της Πάρνηθας: 28 segments, return ~94.6%.
const WHEEL = [0, 1.5, 0, 2, 0, 1.5, 0, 3, 0, 1.5, 0, 2, 0, 5, 0, 1.5, 0, 2, 0, 1.5, 0, 2, 1.5, 0, 0, 1.5, 0, 0];
function playWheel(r = rnd) {
  const i = r(WHEEL.length);
  return { i, x: WHEEL[i] };
}

// ── Rouse Check: throw n d10 (1..5), every one must show 6+. Pays 0.96 x 2^n.
const ROUSE_EDGE = 0.96;
function playRouse(n, r = rnd) {
  const dice = Array.from({ length: n }, () => r(10) + 1);
  return { dice, x: dice.every((d) => d >= 6) ? ROUSE_EDGE * 2 ** n : 0 };
}

// ── Blackjack against Handro: infinite shoe, dealer stands on all 17s,
// blackjack pays 3:2. Double on any first two cards (after a split too, not on
// split aces); split one pair once (same value: any two tens), split aces get
// one card each and 21 there is not blackjack; insurance (half the stake, pays
// 2:1) when his up card is an Ace, before he peeks. A ten up: he peeks at once.
// The table lives in stats.bj between requests; the hole card never leaves the
// server until the round ends.
//   { v: 2, bet, d: [cards], hands: [{ c: [cards], bet, dbl?, done? }], at, phase: 'insure'|'play', ins }
//   ins: null = not offered, 0 = declined, n = the insurance stake
const card = (r = rnd) => r(52); // rank = c % 13 (0 = Ace .. 12 = King), suit = c / 13
function handValue(cards) {
  let v = 0; let aces = 0;
  for (const c of cards) {
    const k = c % 13;
    if (k === 0) { aces += 1; v += 11; } else v += Math.min(10, k + 1);
  }
  while (v > 21 && aces) { v -= 10; aces -= 1; }
  return v;
}
const isBlackjack = (cards) => cards.length === 2 && handValue(cards) === 21;
const tenValue = (c) => Math.min(10, (c % 13) + 1);

// Hands dealt before split/insurance existed ({ bet, p, d, dbl }): read as one hand.
function bjTable(t) {
  if (!t) return null;
  if (t.v === 2) return t;
  return { v: 2, bet: t.bet, d: t.d, hands: [{ c: t.p, bet: t.bet, dbl: !!t.dbl }], at: 0, phase: 'play', ins: null };
}
const bjStake = (t) => t.hands.reduce((a, h) => a + h.bet * (h.dbl ? 2 : 1), 0) + (t.ins || 0);
const canSplit = (t) => t.phase === 'play' && t.hands.length === 1 && t.hands[0].c.length === 2
  && tenValue(t.hands[0].c[0]) === tenValue(t.hands[0].c[1]);
const canDouble = (t) => t.phase === 'play' && t.hands[t.at]?.c.length === 2 && !t.hands[t.at].aces;

// The round is over: what comes back, all hands and the insurance together.
// x = total return over everything staked (a lone blackjack: 2.5).
function bjEnd(t, r, dealerPlays) {
  if (dealerPlays) while (handValue(t.d) < 17) t.d.push(card(r));
  const dv = handValue(t.d);
  const dbj = isBlackjack(t.d);
  const lone = t.hands.length === 1;
  let payout = t.ins && dbj ? t.ins * 3 : 0;
  for (const h of t.hands) {
    const pv = handValue(h.c);
    const pbj = lone && isBlackjack(h.c);
    h.x = pbj ? (dbj ? 1 : 2.5) : dbj || pv > 21 ? 0 : dv > 21 || pv > dv ? 2 : pv === dv ? 1 : 0;
    payout += h.bet * (h.dbl ? 2 : 1) * h.x;
  }
  const stake = bjStake(t);
  return { hand: t, done: true, stake, payout, x: payout / stake };
}
// A split round's log rows, one per hand (insurance rides on the first), so each hand counts as a bet.
// Stakes and payouts add up to the round's bjEnd totals.
function bjRows(t) {
  const dbj = isBlackjack(t.d);
  return t.hands.map((h, i) => {
    const ins = i === 0 ? t.ins || 0 : 0;
    const stake = h.bet * (h.dbl ? 2 : 1);
    return ['blackjack', stake + ins, stake * h.x + (ins && dbj ? ins * 3 : 0),
      { split: true, hand: i + 1, c: h.c, d: t.d, dbl: !!h.dbl, x: h.x, ...(ins ? { ins } : {}) }];
  });
}
// He peeks under an Ace or a ten. Blackjack on either side ends the round.
function bjPeek(t, r) {
  t.phase = 'play';
  if (isBlackjack(t.d) || isBlackjack(t.hands[0].c)) return bjEnd(t, r, false);
  return { hand: t, done: false };
}
// The hand in play is finished: move to the next, or he plays and the round ends.
function bjNext(t, r) {
  t.hands[t.at].done = true;
  while (t.at < t.hands.length && t.hands[t.at].done) {
    t.at += 1;
    const h = t.hands[t.at];
    if (h && handValue(h.c) === 21) h.done = true; // nothing to decide on 21
  }
  if (t.at < t.hands.length) return { hand: t, done: false };
  t.at = t.hands.length - 1;
  return bjEnd(t, r, t.hands.some((h) => handValue(h.c) <= 21));
}

// returns { hand, done } and, when done, { stake, payout, x }
function bjDeal(bet, r = rnd) {
  const p = [card(r), card(r)];
  const d = [card(r), card(r)];
  const t = { v: 2, bet, d, hands: [{ c: p, bet }], at: 0, phase: 'play', ins: null };
  if (d[0] % 13 === 0) { t.phase = 'insure'; return { hand: t, done: false }; }
  return bjPeek(t, r);
}
// action: insure | noinsure | hit | stand | double | split. null = not allowed now.
// The caller takes the extra stake for insure (t.bet / 2), double and split (the hand's bet) first.
function bjAct(t, action, r = rnd) {
  if (t.phase === 'insure') {
    if (action === 'insure') { t.ins = t.bet / 2; return bjPeek(t, r); }
    if (action === 'noinsure') { t.ins = 0; return bjPeek(t, r); }
    if (!['hit', 'stand', 'double', 'split'].includes(action)) return null;
    t.ins = 0; // played on without answering: declined
    const peek = bjPeek(t, r);
    if (peek.done) return peek;
  }
  const h = t.hands[t.at];
  if (action === 'hit') {
    if (h.aces) return null;
    h.c.push(card(r));
    return handValue(h.c) >= 21 ? bjNext(t, r) : { hand: t, done: false };
  }
  if (action === 'stand') return bjNext(t, r);
  if (action === 'double') {
    if (!canDouble(t)) return null;
    h.c.push(card(r));
    h.dbl = true;
    return bjNext(t, r);
  }
  if (action === 'split') {
    if (!canSplit(t)) return null;
    const aces = h.c[0] % 13 === 0;
    t.hands = [{ c: [h.c[0], card(r)], bet: h.bet, aces }, { c: [h.c[1], card(r)], bet: h.bet, aces }];
    t.at = 0;
    if (aces) { t.hands[1].done = true; return bjNext(t, r); } // one card each, no more
    return handValue(t.hands[0].c) === 21 ? bjNext(t, r) : { hand: t, done: false };
  }
  return null;
}

// The days the casino is open: Athens dates YYYY-MM-DD.
function parseDays(raw) {
  try {
    const a = JSON.parse(raw || '[]');
    return Array.isArray(a) ? [...new Set(a.filter((d) => typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d)))].sort() : [];
  } catch { return []; }
}

module.exports = {
  MIN_BET, SLOTS, slotPay, playSlots, ROULETTE_BETS, RED, validRoulettePick, rouletteBets, rouletteLines, rouletteSpin, playRoulette,
  WHEEL, playWheel, ROUSE_EDGE, playRouse, handValue, isBlackjack, bjDeal, bjAct, bjTable, bjStake, bjRows, canSplit, canDouble, INSIDE, parseDays,
};
