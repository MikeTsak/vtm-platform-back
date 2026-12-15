// back/services/snowRoulette.js
//
// The ONE roulette table of Mike's Casino, shared by everybody (user 12-15: "one
// roulette for all, it's only up to 25 players"). Pure rules, no database: the
// state lives in a single snow_poker_tables row (id ID, seats always empty so
// the poker lookups skip it), locked per request by routes/snow.js, which pays
// the players. Time is lazy like poker's: every poll/bet calls tick(t, now).
//
// A round: idle -> the first bet opens betting (BET_MS) -> at close the server
// throws the ball (n is not in the state before that) -> the ball spins for
// SPIN_MS on every screen at once -> settle: everyone is paid, phase 'result'
// stays until the next first bet. Stakes leave a player's balance when they
// bet; only the payout comes back at settle (net moves total, as the other games).
const casino = require('./snowCasino');

const ID = 201;
const BET_MS = 30_000; // betting window, from the first chip of a round
const SPIN_MS = 8_000; // from the throw to the payout: the wheel animation is ~6.5 s
const HISTORY = 14;

const newTable = () => ({ id: ID, name: 'Ρουλέτα', seats: [], seq: 0, round: 0, season: null, phase: 'idle', close_ms: null, n: null, bets: {}, results: null, history: [] });

// list: the validated [{ pick, bet }] from casino.rouletteBets. null when it went in, else why not.
function place(t, c, name, list, now, season) {
  if (t.phase === 'spin') return 'Rien ne va plus: η μπίλια γυρνάει.';
  if (t.phase === 'betting' && now >= t.close_ms) return 'Rien ne va plus: η μπίλια γυρνάει.';
  if (t.phase !== 'betting') { // the first chip of a new round opens the betting
    Object.assign(t, { round: t.round + 1, season, phase: 'betting', close_ms: now + BET_MS, n: null, bets: {}, results: null });
  }
  const mine = t.bets[c] || (t.bets[c] = { name, lines: {} });
  mine.name = name;
  for (const { pick, bet } of list) mine.lines[pick] = (mine.lines[pick] || 0) + bet;
  t.seq++;
  return null;
}

// Time moves the round on. Returns the payouts due now (one per player, at settle).
function tick(t, now, rnd) {
  const settled = [];
  if (t.phase === 'betting' && now >= t.close_ms) {
    if (Object.keys(t.bets).length) { t.n = casino.rouletteSpin(rnd); t.phase = 'spin'; t.seq++; } else { t.phase = 'idle'; t.seq++; }
  }
  if (t.phase === 'spin' && now >= t.close_ms + SPIN_MS) {
    t.results = {};
    for (const [c, b] of Object.entries(t.bets)) {
      const stake = Object.values(b.lines).reduce((a, v) => a + v, 0);
      const r = casino.rouletteLines(Object.entries(b.lines).map(([pick, bet]) => ({ pick: /^\d+$/.test(pick) ? Number(pick) : pick, bet })), t.n);
      t.results[c] = { name: b.name, stake, payout: r.payout, net: r.payout - stake, bets: r.bets };
      settled.push({ c: Number(c), stake, payout: r.payout, net: r.payout - stake, bets: r.bets });
    }
    t.history = [t.n, ...t.history].slice(0, HISTORY);
    t.phase = 'result';
    t.seq++;
  }
  return settled;
}

// Does a poll need the table lock (is a tick due), or can it just read?
const due = (t, now) => (t.phase === 'betting' && now >= t.close_ms) || (t.phase === 'spin' && now >= t.close_ms + SPIN_MS);

// The table as player `me` sees it: everybody's bets are public (every spot's
// total, who has how much on), the ball only once it has been thrown.
function view(t, me, now) {
  const spots = {};
  const players = Object.entries(t.bets).map(([c, b]) => {
    const entries = Object.entries(b.lines);
    for (const [pick, v] of entries) spots[pick] = (spots[pick] || 0) + v;
    return {
      name: b.name, me: Number(c) === me, total: entries.reduce((a, [, v]) => a + v, 0), spots: entries.length,
      top: entries.sort((a, b2) => b2[1] - a[1]).slice(0, 3).map(([pick, v]) => ({ pick, bet: v })),
    };
  }).sort((a, b) => b.total - a.total);
  const out = { now, round: t.round, phase: t.phase, close_ms: t.close_ms, spin_ms: t.close_ms, bet_ms: BET_MS, spin_len_ms: SPIN_MS, history: t.history, spots, players, mine: t.bets[me]?.lines || {} };
  if (t.phase === 'spin' || t.phase === 'result') out.n = t.n;
  if (t.phase === 'result' && t.results) {
    out.result = t.results[me] ? { stake: t.results[me].stake, payout: t.results[me].payout, net: t.results[me].net, bets: t.results[me].bets } : null;
    out.board = Object.values(t.results).map((r) => ({ name: r.name, stake: r.stake, net: r.net })).sort((a, b2) => b2.net - a.net);
  }
  return out;
}

module.exports = { ID, BET_MS, SPIN_MS, newTable, place, tick, due, view };
