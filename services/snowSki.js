// services/snowSki.js
//
// Κατάβαση στην Πάρνηθα (user 12-31): the snow game's New Year event, an endless runner on skis (three
// lanes, after Subway Surfers). The first sunrise of the year comes down the mountain behind the player
// and every hit lets it closer; when it reaches them the run is over. A chill Θηριάνθρωπος skis along and
// never ends it; his scary cousin (the skinwalker of our own Parnitha 1937) has a few stretches to himself.
// Open on the Athens days in app_settings snow_ski_days (Admin > Snow / the Calendar).
//
// The browser plays the run (front/src/components/snowSkiRun.js) with the numbers below and reports what
// happened; the server times it, refuses what that time does not allow, and works out the prize.
// ponytail: the moves are not replayed, so a cheater can claim a perfect run. It pays what a real
// perfect run pays; send the inputs and simulate them here if the board ever needs more.
const DEFAULT_DAYS = '["2027-01-01"]'; // opens by itself, with nothing saved in the settings yet

const RUN_MAX_MS = 20 * 60e3;      // a run can be paused (another tab), but not kept for later
const SPEED = { start: 15, gain: 0.11, top: 34, gold: 6 }; // m/s, m/s more every second, never above; a golden ρόδι, the bat and the mule add to it
// The sunlight, in metres behind the player. rest: what clean skiing wins every second; tire: how much less
// of that is left with each second that passes, so every run ends; hit / rodi: what one costs / gives.
const SUN = { start: 45, max: 50, rest: 1.5, tire: 0.014, hit: 34, rodi: 0.6 };
const STOP = 2027;                 // where the Θηριάνθρωπος stops for the view: past it, he is beaten. Pays the whole distance prize
const DIGITS = 4;                  // 2, 0, 2, 7
const DIGIT_GAP = 250;             // metres: one digit waits at every multiple of it
// One power-up about every `gap` metres; the rest are the seconds each one lasts (the eye waits for a hit).
const POWER = { first: 130, gap: 190, gold: 5, bat: 5, shade: 8, magnet: 8, mule: 10 };
// The cousin's stretches: where the first starts, metres between two, strikes in each, seconds between strikes.
const COUSIN = { first: 850, every: 1300, strikes: 6, gap: 1.45 };
// Points, times the combo: x2 after `every` things in a row, up to x`top`; it loosens after `hold` quiet
// seconds and a hit ends it. close: seconds before a tree that still count as a close shave.
const SCORE = { metre: 1, rodi: 10, over: 15, shave: 30, digit: 100, power: 50, cousin: 500, rival: 1000, every: 12, top: 5, hold: 6, close: 0.42 };
// The first three of the score board when the event closes: minutes of their own production.
const PODIUM_MIN = [120, 60, 30];
const PODIUM_LATCH = 'snow_ski_podium'; // the last ski day that was paid
const PAID_RUNS = 3;
const PAY_MIN = { distance: 30, gates: 10, rival: 10 }; // minutes of the player's own production
const FLOOR_PER_MIN = 5;           // snow per prize minute for a player with no helpers

// The most metres anybody can cover in that many seconds.
function farthest(secs) {
  const ramp = Math.min(secs, (SPEED.top - SPEED.start) / SPEED.gain);
  return SPEED.start * ramp + (SPEED.gain * ramp * ramp) / 2 + SPEED.top * (secs - ramp) + SPEED.gold * secs;
}

// More points than any run has in it (the slope's own test keeps a perfect skier under this).
const mostScore = (m) => 3000 + m * 30;

// What a reported run is worth believing, or null when the time that passed does not allow it.
function judge(report, elapsedMs) {
  const m = Math.floor(Number(report?.m));
  const gates = Number(report?.gates);
  if (!Number.isFinite(m) || m < 0 || !Number.isInteger(gates) || gates < 0 || gates > DIGITS) return null;
  if (elapsedMs > RUN_MAX_MS || m > farthest(elapsedMs / 1000 + 1)) return null; // a second of grace for the clocks
  if (m < gates * DIGIT_GAP) return null;
  const [score, rodia, combo] = ['score', 'rodia', 'combo'].map((k) => (report[k] === undefined ? 0 : Number(report[k])));
  if (![score, rodia, combo].every((n) => Number.isInteger(n) && n >= 0) || score > mostScore(m) || rodia > m / 2 + 20 || combo > m + 20) return null;
  return { m, gates, allGates: gates === DIGITS, beat: m > STOP, score, rodia, combo };
}

// The prize of one judged run: minutes of production, and never nothing for a run that went somewhere.
function reward(j, perSec) {
  const minutes = PAY_MIN.distance * Math.min(1, j.m / STOP) + (j.allGates ? PAY_MIN.gates : 0) + (j.beat ? PAY_MIN.rival : 0);
  return { minutes, amount: Math.round(Math.max(minutes * FLOOR_PER_MIN, minutes * 60 * perSec)) };
}

// One finished run into the player's records. Returns which of their own records it broke.
function keep(k, j) {
  const broke = {};
  for (const [mine, now] of [['best', j.m], ['score', j.score], ['rodia', j.rodia], ['combo', j.combo]]) if (now > (Number(k[mine]) || 0)) { broke[mine] = true; k[mine] = now; }
  k.runs += 1;
  k.metres += j.m;
  if (j.beat) k.beat += 1;
  if (j.allGates) k.gates += 1;
  k.last = [{ m: j.m, score: j.score }, ...(Array.isArray(k.last) ? k.last : [])].slice(0, 5);
  return broke;
}

// The podium: stats.ski.prize (1, 2 or 3) is written by the job below and turned into snow the next time
// the player's save is read, at the production they have then.
function collect(s, perSec) {
  const place = Number(s.stats.ski?.prize);
  if (!PODIUM_MIN[place - 1]) return null;
  delete s.stats.ski.prize;
  if (place === 1) s.stats.ski.champ = (Number(s.stats.ski.champ) || 0) + 1;
  const minutes = PODIUM_MIN[place - 1];
  const amount = Math.round(Math.max(minutes * FLOOR_PER_MIN, minutes * 60 * perSec));
  s.balance += amount;
  s.total += amount;
  return { place, amount };
}

// The ski day whose podium is due at `now`, or null while the event is open, was paid, or is long gone.
// Waits for runs that started before midnight (RUN_MAX_MS).
function podiumDay(days, paidDay, now, dateOf) {
  const today = dateOf(now - RUN_MAX_MS - 60e3);
  if (days.includes(today) || days.includes(dateOf(now))) return null;
  const last = days.filter((d) => d < today).sort().pop();
  return last && last !== paidDay && last >= dateOf(now - 5 * 86400e3) ? last : null;
}
// jobs/index.js, every 10 minutes. The latch goes first: a crash must not pay twice.
async function payPodium(pool, { getSetting, getSettingStrict, setSetting, now = Date.now() }) {
  const game = require('./snowGame');
  const days = require('./snowCasino').parseDays(await getSetting('snow_ski_days', DEFAULT_DAYS));
  const day = podiumDay(days, await getSettingStrict(PODIUM_LATCH, ''), now, (t) => game.athens(t).date);
  if (!day) return 'nothing due';
  await setSetting(PODIUM_LATCH, day);
  const season = game.seasonKey();
  // equal scores: the longer run first, as on the board the players see
  const top = (await require('./snowStats').skiPlayers(pool, season)).filter((p) => p.score > 0).sort((a, b) => b.score - a.score).slice(0, PODIUM_MIN.length);
  for (const [i, p] of top.entries()) await pool.query("UPDATE snow_game SET stats = JSON_SET(stats, '$.ski.prize', ?) WHERE season = ? AND character_id = ?", [i + 1, season, p.id]);
  return `podium of ${day}: ${top.length} prize(s)`;
}

// The same mountain for everyone that day.
const seedFor = (date) => [...date].reduce((h, c) => Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0, 2166136261);

// stats.ski, with today's paid runs counted from zero on a new day.
function record(stats, date) {
  const k = { runs: 0, best: 0, metres: 0, beat: 0, gates: 0, score: 0, rodia: 0, combo: 0, last: [], ...(stats.ski || {}) };
  if (k.day !== date) { k.day = date; k.paid = 0; }
  stats.ski = k;
  return k;
}

module.exports = {
  DEFAULT_DAYS, RUN_MAX_MS, SPEED, SUN, STOP, DIGITS, DIGIT_GAP, POWER, COUSIN, SCORE, PAID_RUNS, PAY_MIN, PODIUM_MIN, PODIUM_LATCH, farthest, mostScore, judge, reward, seedFor, record, keep, collect, podiumDay, payPodium,
};
