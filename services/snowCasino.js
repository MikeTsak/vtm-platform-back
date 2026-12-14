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
// pick: one of ROULETTE_BETS, or a number 0..36 (straight up, x36)
function validRoulettePick(pick) {
  if (typeof pick === 'string' && Object.hasOwn(ROULETTE_BETS, pick)) return pick;
  const n = Number(pick);
  return Number.isInteger(n) && n >= 0 && n <= 36 ? n : null;
}
const rouletteX = (pick, n) => (typeof pick === 'number' ? (n === pick ? 36 : 0) : (ROULETTE_BETS[pick].wins(n) ? ROULETTE_BETS[pick].x : 0));
// [{ pick, bet }] -> the same list, chips on one spot merged; null if any spot or chip is bad.
// At most every spot on the table (37 numbers + 12 outside).
function rouletteBets(list, minBet = MIN_BET) {
  if (!Array.isArray(list) || !list.length || list.length > 49) return null;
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
function playRoulette(bets, r = rnd) {
  const n = r(37);
  const lines = bets.map((b) => ({ ...b, x: rouletteX(b.pick, n) }));
  return { n, color: n === 0 ? 'green' : RED.has(n) ? 'red' : 'black', bets: lines, payout: lines.reduce((t, b) => t + b.bet * b.x, 0) };
}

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

// ── Blackjack against Mike: infinite shoe, dealer stands on all 17s,
// blackjack pays 3:2, double on the first two cards, no split, no insurance.
// The hand lives in stats.bj between requests; the hole card never leaves the
// server until the hand ends.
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

// returns { hand, done, x } ; x = total return on the stake (stake includes a double)
function bjDeal(bet, r = rnd) {
  const hand = { bet, p: [card(r), card(r)], d: [card(r), card(r)] };
  return bjCheck(hand, r, true);
}
function bjCheck(hand, r, first = false) {
  const pv = handValue(hand.p);
  if (first) {
    const pb = isBlackjack(hand.p); const db = isBlackjack(hand.d);
    if (pb || db) return { hand, done: true, x: pb && db ? 1 : pb ? 2.5 : 0 };
  }
  if (pv > 21) return { hand, done: true, x: 0 };
  return { hand, done: false };
}
function bjDealerPlays(hand, r) {
  while (handValue(hand.d) < 17) hand.d.push(card(r));
  const pv = handValue(hand.p); const dv = handValue(hand.d);
  return { hand, done: true, x: dv > 21 || pv > dv ? 2 : pv === dv ? 1 : 0 };
}
function bjAct(hand, action, r = rnd) {
  if (action === 'hit') {
    hand.p.push(card(r));
    const res = bjCheck(hand, r);
    if (res.done || handValue(hand.p) < 21) return res;
    return bjDealerPlays(hand, r); // 21: nothing left to do
  }
  if (action === 'stand') return bjDealerPlays(hand, r);
  if (action === 'double') {
    hand.p.push(card(r));
    hand.dbl = true;
    const res = bjCheck(hand, r);
    return res.done ? res : bjDealerPlays(hand, r);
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
  MIN_BET, SLOTS, slotPay, playSlots, ROULETTE_BETS, RED, validRoulettePick, rouletteBets, playRoulette,
  WHEEL, playWheel, ROUSE_EDGE, playRouse, handValue, isBlackjack, bjDeal, bjAct, parseDays,
};
