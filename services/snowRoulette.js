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
// SPIN_MS on every screen at once -> settle: everyone is paid -> RESULT_MS of
// results -> the next round opens BY ITSELF (a round about every 45 s while
// people keep betting). A betting window that closes with no bets at all sends
// the table back to idle: it waits for the next first bet and never spins empty.
// Stakes leave a player's balance when they bet (and come back if they cancel
// before close); only the payout comes back at settle (net moves total, as the other games).
const casino = require('./snowCasino');

const ID = 201;
const BET_MS = 30_000; // betting window
const SPIN_MS = 8_000; // from the throw to the payout: the wheel animation is ~6.5 s
const RESULT_MS = 7_000; // results on screen before the next round opens
const HISTORY = 14;
const FEED = 8; // "Ann put 5K on red" lines kept for the round

const newTable = () => ({ id: ID, name: 'Ρουλέτα', seats: [], seq: 0, round: 0, season: null, phase: 'idle', close_ms: null, next_ms: null, n: null, bets: {}, feed: [], results: null, history: [] });

// A saved row from an older build may lack newer fields (feed, history...): fill them from a fresh table.
const load = (raw) => ({ ...newTable(), ...JSON.parse(raw) });

const open = (t, at, season) => Object.assign(t, { round: t.round + 1, season: season ?? t.season, phase: 'betting', close_ms: at + BET_MS, next_ms: null, n: null, bets: {}, feed: [], results: null });

// list: the validated [{ pick, bet }] from casino.rouletteBets. null when it went in, else why not.
function place(t, c, name, list, now, season) {
  if (t.phase === 'spin' || (t.phase === 'betting' && now >= t.close_ms)) return 'Rien ne va plus: η μπίλια γυρνάει.';
  if (t.phase === 'result') return 'Ο επόμενος γύρος ανοίγει σε λίγο.';
  if (t.phase !== 'betting') open(t, now, season); // idle: the first chip opens the betting
  const mine = t.bets[c] || (t.bets[c] = { name, lines: {} });
  mine.name = name;
  for (const { pick, bet } of list) mine.lines[pick] = (mine.lines[pick] || 0) + bet;
  const best = list.reduce((a, x) => (x.bet > a.bet ? x : a), list[0]);
  t.feed = [...t.feed, { c, name, amount: list.reduce((a, x) => a + x.bet, 0), pick: String(best.pick), more: list.length - 1 }].slice(-FEED);
  t.seq++;
  return null;
}

// Takes your chips back before the ball is thrown. Returns the stake, or null if there is nothing to take.
function cancel(t, c, now) {
  if (t.phase !== 'betting' || now >= t.close_ms || !t.bets[c]) return null;
  const stake = Object.values(t.bets[c].lines).reduce((a, v) => a + v, 0);
  delete t.bets[c];
  t.feed = t.feed.filter((f) => f.c !== c);
  t.seq++;
  return stake;
}

// Time moves the round on. Returns the payouts due now (one per player, at settle).
function tick(t, now, rnd) {
  const settled = [];
  for (let i = 0; i < 5; i++) { // a table nobody polled for a while catches up round by round
    if (t.phase === 'betting' && now >= t.close_ms) {
      if (Object.keys(t.bets).length) { t.n = casino.rouletteSpin(rnd); t.phase = 'spin'; } else t.phase = 'idle';
      t.seq++;
    } else if (t.phase === 'spin' && now >= t.close_ms + SPIN_MS) {
      t.results = {};
      for (const [c, b] of Object.entries(t.bets)) {
        const stake = Object.values(b.lines).reduce((a, v) => a + v, 0);
        const r = casino.rouletteLines(Object.entries(b.lines).map(([pick, bet]) => ({ pick: /^\d+$/.test(pick) ? Number(pick) : pick, bet })), t.n);
        t.results[c] = { name: b.name, stake, payout: r.payout, net: r.payout - stake, bets: r.bets };
        settled.push({ c: Number(c), stake, payout: r.payout, net: r.payout - stake, bets: r.bets });
      }
      t.history = [t.n, ...t.history].slice(0, HISTORY);
      t.phase = 'result';
      t.next_ms = t.close_ms + SPIN_MS + RESULT_MS;
      t.seq++;
    } else if (t.phase === 'result' && now >= t.next_ms) {
      open(t, t.next_ms); // the next round opens by itself; it ends in idle if nobody bets
      t.seq++;
    } else break;
  }
  return settled;
}

// Does a poll need the table lock (is a tick due), or can it just read?
const due = (t, now) => (t.phase === 'betting' && now >= t.close_ms) || (t.phase === 'spin' && now >= t.close_ms + SPIN_MS) || (t.phase === 'result' && now >= t.next_ms);

// The table as player `me` sees it: everybody's bets are public (each player's
// chips, each spot's total), the ball only once it has been thrown.
function view(t, me, now) {
  const spots = {};
  const players = Object.entries(t.bets).map(([c, b]) => {
    let total = 0;
    for (const [pick, v] of Object.entries(b.lines)) { spots[pick] = (spots[pick] || 0) + v; total += v; }
    return { id: Number(c), name: b.name, me: Number(c) === me, total, lines: b.lines };
  }).sort((a, b) => b.total - a.total);
  const out = {
    now, round: t.round, phase: t.phase, close_ms: t.close_ms, next_ms: t.next_ms, spin_ms: t.close_ms, bet_ms: BET_MS, spin_len_ms: SPIN_MS,
    history: t.history, spots, players, feed: t.feed.map(({ name, amount, pick, more }) => ({ name, amount, pick, more })), mine: t.bets[me]?.lines || {},
  };
  if (t.phase === 'spin' || t.phase === 'result') out.n = t.n;
  if (t.phase === 'result' && t.results) {
    out.result = t.results[me] ? { stake: t.results[me].stake, payout: t.results[me].payout, net: t.results[me].net, bets: t.results[me].bets } : null;
    out.board = Object.values(t.results).map((r) => ({ name: r.name, stake: r.stake, net: r.net })).sort((a, b2) => b2.net - a.net);
  }
  return out;
}

module.exports = { ID, BET_MS, SPIN_MS, RESULT_MS, newTable, load, place, cancel, tick, due, view };
