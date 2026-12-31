// services/snowStats.js
//
// Admin > Snow: the snow game's season in cards, the same display-ready card
// kinds as Admin > Stats (services/adminStats.js), so the page can tick them
// into the same exported images. Character names only; hidden characters and
// admin practice saves (negative character_id, no characters row) never show.
const game = require('./snowGame');
const carols = require('./snowCarols');
const { big } = require('../utils/bigNumber');
const { award: baseAward, hero, tiles, bars, columns, list, section, num, athens } = require('./adminStats');

// Clicks and play time only exist from this deploy on (stats.clicks / play_s).
const COUNTING_SINCE = '14 Dec 2026';

function hours(secs) {
  const m = Math.round(secs / 60);
  return m < 60 ? `${m} min` : `${Math.floor(m / 60)} h ${String(m % 60).padStart(2, '0')} min`;
}
const DAY = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'Europe/Athens' });

// opts.doors: the Κάλαντα doors as routes/snow.js carolHosts() lists them (visible hosts only).
async function buildSnowStats(pool, now = new Date(), opts = {}) {
  const season = game.seasonKey(now);
  const ends = game.seasonEnd(season);
  const [rows] = await pool.query(
    `SELECT g.total, g.balance, g.tool, g.helpers, g.upgrades, g.achievements, g.stats, g.prestige, g.perks,
            (g.last_golden_at IS NOT NULL) AS unlocked, g.character_id, c.user_id, c.name, c.clan
       FROM snow_game g JOIN ${game.CHARS_SQL} c ON c.id = g.character_id
      WHERE g.season = ? AND ${game.activeSql()} AND (g.last_golden_at IS NOT NULL OR g.total > 0)`,
    [season]
  );
  const players = rows.map((r) => {
    const helpers = game.parseHelpers(r.helpers);
    const st = game.parseStats(r.stats);
    const n = (k) => Number(st[k]) || 0;
    return {
      id: r.character_id,
      // players show their avatar (user), never a clan logo: clan logos are for the clan rows only
      c: { name: r.name, clan: null, user: r.user_id > 0 ? r.user_id : null },
      clan: r.clan || null,
      unlocked: !!r.unlocked,
      total: Number(r.total) || 0,
      balance: Number(r.balance) || 0,
      tool: Number(r.tool) || 0,
      helpers,
      helperCount: Object.values(helpers).reduce((a, b) => a + b, 0),
      upgrades: game.parseList(r.upgrades).length,
      badges: game.parseList(r.achievements),
      perks: new Set(game.parseList(r.perks)).size, // a deep_blood rank is not another perk
      prestige: Number(r.prestige) || 0,
      clicks: n('clicks'), play: n('play_s'), nights: n('nights'), golden: n('golden'),
      hunterWins: n('hunter_wins'), hunterLosses: n('hunter_losses'), beasts: n('beasts'),
      breachOk: n('breach_ok'), breachFail: n('breach_fail'), gifts: n('gifts'), advent: n('advent_days'),
    };
  });

  // History (migration 0097, from 14 Dec 2026): who did what first, and when they play.
  const byId = new Map(players.map((p) => [p.id, p]));
  const [evs] = await pool.query(
    `SELECT kind, ref, character_id, DATE_FORMAT(at_utc, '%Y-%m-%dT%H:%i:%sZ') AS at FROM snow_events
      WHERE season = ? AND (kind IN ('badge', 'unlock', 'diablerie', 'perk') OR (kind = 'tool' AND ref = 'plow') OR (kind = 'helper' AND ref = 'sun'))
      ORDER BY at_utc, id`,
    [season]
  );
  const firsts = new Map(); // 'kind:ref' or 'kind' -> { p, at }, visible characters only
  for (const e of evs) {
    const p = byId.get(e.character_id);
    if (!p) continue;
    for (const key of [`${e.kind}:${e.ref}`, e.kind]) if (!firsts.has(key)) firsts.set(key, { p, at: Date.parse(e.at) });
  }
  const WHEN = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZone: 'Europe/Athens' });
  const first = (id, title, icon, key, what) => {
    const f = firsts.get(key);
    return f ? { id, kind: 'award', title, icon, name: f.p.c.name, user: f.p.c.user, value: `${what}, ${WHEN.format(f.at)}` } : null;
  };
  const firstBadges = game.ACHIEVEMENTS.filter((a) => !a.event && firsts.has(`badge:${a.id}`))
    .map((a) => { const f = firsts.get(`badge:${a.id}`); return { name: f.p.c.name, user: f.p.c.user, value: `${a.secret ? 'a secret badge' : a.name} · ${WHEN.format(f.at)}` }; }); // posters never spoil a secret

  const [acts] = await pool.query(
    `SELECT character_id, DATE_FORMAT(hour_utc, '%Y-%m-%dT%H:00:00Z') AS h, clicks, play_s FROM snow_activity WHERE season = ?`,
    [season]
  );
  const grid = Array.from({ length: 7 }, () => Array(24).fill(0));
  const perDay = new Map();
  for (const a of acts) {
    if (!byId.has(a.character_id)) continue;
    const t = athens(Date.parse(a.h));
    grid[t.dow][t.hour] += Number(a.play_s) / 60;
    perDay.set(t.day, (perDay.get(t.day) || 0) + Number(a.clicks));
  }
  const days = [...perDay.keys()].sort().slice(-14);
  const SHORT = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' });
  const heatmap = acts.length ? {
    id: 'snow.heatmap', kind: 'heatmap', title: 'When Athens shovels (minutes played)', unit: 'minutes',
    rows: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'], grid: grid.map((r) => r.map((m) => Math.round(m))),
  } : null;

  // ΑΑΔΕ's cut: 10% of every gift and will, plus every pile left to it outright (snow_events 'will'/'aade', since 14 Dec)
  const [[{ cut }]] = await pool.query('SELECT COALESCE(SUM(amount - landed), 0) AS cut FROM snow_gifts WHERE season = ?', [season]);
  const [[{ piles }]] = await pool.query("SELECT COALESCE(SUM(amount), 0) AS piles FROM snow_events WHERE season = ? AND kind = 'will' AND ref = 'aade'", [season]);
  const aade = Number(cut) + Number(piles);

  const sum = (k) => players.reduce((a, p) => a + p[k], 0);
  const ranked = (k) => players.filter((p) => p[k] > 0).sort((a, b) => b[k] - a[k]).map((p) => ({ c: p.c, n: p[k] }));
  const top = (k, fmt, max = 10) => ranked(k).slice(0, max).map((e) => ({ name: e.c.name, user: e.c.user, value: fmt(e.n) }));
  const barsOf = (k, max = 12) => ranked(k).slice(0, max).map((e) => ({ label: e.c.name, user: e.c.user, value: Math.round(e.n) }));
  // adminStats' award, plus the winner's avatar when there is one winner
  const award = (id, title, icon, list, value) => {
    const a = baseAward(id, title, icon, list, value);
    if (a && list.filter((e) => e.n === list[0].n).length === 1) a.user = list[0].c.user;
    return a;
  };

  const clans = new Map();
  for (const p of players) if (p.clan) clans.set(p.clan, (clans.get(p.clan) || 0) + p.total);
  const clanRows = [...clans].sort((a, b) => b[1] - a[1]).map(([clan, t]) => ({ name: clan, clan, value: big(t) }));

  const helperRows = game.HELPERS
    .map((h) => ({ label: h.name, value: players.reduce((a, p) => a + (p.helpers[h.id] || 0), 0) }))
    .filter((h) => h.value > 0).sort((a, b) => b.value - a.value);
  const toolRows = game.TOOLS
    .map((t, i) => ({ label: t.name, value: players.filter((p) => p.unlocked && p.tool === i).length }))
    .filter((t) => t.value > 0);
  const badgeRows = game.ACHIEVEMENTS.filter((a) => !a.secret)
    .map((a) => ({ name: a.name, n: players.filter((p) => p.badges.includes(a.id)).length }))
    .filter((a) => a.n > 0).sort((a, b) => a.n - b.n).slice(0, 8)
    .map((a) => ({ name: a.name, value: `${a.n} ${a.n === 1 ? 'player' : 'players'}` }));
  const toolName = (i) => game.TOOLS[i]?.name || '';
  const playMins = barsOf('play', 15).map((b) => ({ ...b, value: Math.round(b.value / 60) }));
  const since = `Counting since ${COUNTING_SINCE}`;

  const kotes = players.map((p) => ({ c: p.c, n: p.helpers.kotes || 0 })).filter((e) => e.n).sort((a, b) => b.n - a.n);
  const suns = players.map((p) => ({ c: p.c, n: p.helpers.sun || 0 })).filter((e) => e.n).sort((a, b) => b.n - a.n);
  const champ = ranked('total');

  // Mike's Casino (migration 0098): every bet, every poker seat, every hand
  const casino = await casinoCards(pool, season, byId, award);
  // Κάλαντα (migration 0101): every song started, at every door
  const kalanda = await carolCards(pool, season, byId, award, opts.doors || [], WHEN);
  // Το Χρηματιστήριο του Αγίου Κάιν (migration 0107): every trade, gift, follow and the Christmas cash-out
  const market = await marketCards(pool, season, byId, award);
  // The Haven weekend (services/snowHavenStats.js), this weekend's houses only
  const { buildHavenStats } = require('./snowHavenStats'); // here, not at the top: it requires this file
  const haven = (await buildHavenStats(pool, now, opts.strikeId || null)).sections;

  const grass = await grassCards(pool, season, now, award, WHEN);
  const ski = await skiCards(pool, season, award);

  const sections = [
    section('season', `Χειμώνας ${season}`, 'fa-moon', [
      hero('snow.total', 'Χιόνι που φτυαρίστηκε στην Αθήνα', big(sum('total')),
        `by ${num(players.length)} ${players.length === 1 ? 'vampire' : 'vampires'} who should be hunting instead`),
      tiles('snow.tiles', 'The season so far', [
        { label: 'Vampires in the snow', value: num(players.filter((p) => p.unlocked).length), sub: 'caught the golden flake' },
        { label: 'Time lost to a snowball', value: hours(sum('play')), sub: since },
        { label: 'Clicks (RIP mice)', value: num(sum('clicks')), sub: since },
        { label: 'Helpers hired', value: num(sum('helperCount')), sub: 'ένσημα paid: 0' },
        { label: 'Upgrades bought', value: num(sum('upgrades')) },
        { label: 'Golden flakes caught', value: num(sum('golden')) },
        { label: 'Diablerie levels', value: num(sum('prestige')), sub: 'nobody saw anything' },
        { label: 'Gifts sent', value: num(sum('gifts')), sub: 'ΑΑΔΕ kept 10%' },
        { label: 'ΑΑΔΕ collected', value: big(aade), sub: `${big(Number(cut))} in gift tax, ${big(Number(piles))} left to it` },
        { label: 'Advent presents', value: num(sum('advent')) },
        { label: 'The board melts on', value: DAY.format(ends) },
      ]),
    ]),
    section('court', 'Η Χειμερινή Αυλή', 'fa-crown', [
      champ.length ? award('snow.a.champ', 'Πρόεδρος Snow', 'fa-crown', champ, (n) => `${big(n)} snow. Bow.`) : null,
      list('snow.board', 'Most snow this season', top('total', big)),
      list('snow.clans', 'Which clan shovels hardest', clanRows),
      list('snow.rich', 'Sitting on a pile and spending none', top('balance', big)),
    ]),
    section('awards', 'Winter awards', 'fa-star', [
      award('snow.a.play', 'Cannot stop playing', 'fa-clock', ranked('play'), (n) => `${hours(n)} staring at a snowball`),
      award('snow.a.clicks', 'Fastest claws', 'fa-burst', ranked('clicks'), (n) => `${num(n)} clicks. The mouse has filed a complaint.`),
      award('snow.a.helpers', 'Biggest crew', 'fa-user', ranked('helperCount'), (n) => `${num(n)} helpers, zero ένσημα`),
      award('snow.a.upgrades', 'Best equipped', 'fa-screwdriver-wrench', ranked('upgrades'), (n) => `${num(n)} upgrades`),
      award('snow.a.tool', 'Best tool in the shed', 'fa-chess-rook', ranked('tool'), (n) => toolName(n)),
      award('snow.a.diablerie', 'Deepest Diablerie', 'fa-droplet', ranked('prestige'), (n) => `level ${num(n)}. Ask no questions.`),
      award('snow.a.badges', 'Badge collector', 'fa-star', players.map((p) => ({ c: p.c, n: p.badges.filter((id) => !game.EVENT_BADGE_IDS.has(id)).length })).filter((e) => e.n).sort((a, b) => b.n - a.n), (n) => `${n} of ${game.ACHIEVEMENTS.length - game.EVENT_BADGE_IDS.size} badges`),
      award('snow.a.golden', 'Golden eye', 'fa-wand-magic-sparkles', ranked('golden'), (n) => `${num(n)} golden flakes. Suspiciously lucky.`),
      award('snow.a.hunter', 'Outran the Hunters', 'fa-shield-halved', ranked('hunterWins'), (n) => `${num(n)} red flakes won`),
      award('snow.a.unlucky', 'Caught by the Hunters', 'fa-triangle-exclamation', ranked('hunterLosses'), (n) => `${num(n)} red flakes lost. Thoughts and prayers.`),
      award('snow.a.beast', 'Let the Beast out', 'fa-paw', ranked('beasts'), (n) => `${num(n)} frenzies over snow`),
      award('snow.a.masquerade', 'Keeper of the Masquerade', 'fa-eye-slash', ranked('breachOk'), (n) => `${num(n)} breaches covered up. Nothing to see here.`),
      award('snow.a.breach', 'Left footprints', 'fa-eye', ranked('breachFail'), (n) => `${num(n)} breaches missed. The Sheriff is asking.`),
      award('snow.a.gifts', 'Most generous', 'fa-handshake', ranked('gifts'), (n) => `${num(n)} gifts. ΑΑΔΕ says thanks.`),
      award('snow.a.nights', 'Every single night', 'fa-moon', ranked('nights'), (n) => `${num(n)} nights in the snow`),
      award('snow.a.kotes', 'Κοτέεεες', 'fa-paw', kotes, (n) => `${num(n)} κότες on the payroll`),
      award('snow.a.sun', 'Owns the Sun (yes, that one)', 'fa-triangle-exclamation', suns, (n) => `${num(n)} suns. Bold, for a vampire.`),
    ]),
    section('firsts', 'Οι πρώτοι', 'fa-rocket', [
      first('snow.f.unlock', 'First into the snow', 'fa-wand-magic-sparkles', 'unlock', 'caught the first golden flake'),
      first('snow.f.plow', "First behind the Prince's wheel", 'fa-chess-rook', 'tool:plow', 'bought the plow'),
      first('snow.f.sun', 'First to buy the Sun', 'fa-triangle-exclamation', 'helper:sun', 'a vampire, buying the Sun'),
      first('snow.f.diablerie', 'First Diablerie', 'fa-droplet', 'diablerie', 'went first'),
      first('snow.f.perk', 'First Blood Bond', 'fa-handshake', 'perk', 'bonded first'),
      list('snow.f.badges', 'First to earn each badge', firstBadges),
    ]),
    section('play', 'Ποιος δεν κοιμάται', 'fa-clock', [
      heatmap,
      columns('snow.perday', 'Clicks per night', days.map((d) => ({ label: SHORT.format(new Date(`${d}T12:00:00Z`)), value: perDay.get(d) }))),
      bars('snow.minutes', 'Minutes spent shovelling', playMins, 'min'),
      bars('snow.clicks', 'Clicks', barsOf('clicks', 15), 'clicks'),
      bars('snow.nights', 'Nights in the snow', barsOf('nights', 15), 'nights'),
    ]),
    section('stuff', 'Ποιος έχει τι', 'fa-chess-rook', [
      bars('snow.crew', 'Biggest crews', barsOf('helperCount', 15), 'helpers'),
      bars('snow.helpers', 'Who Athens hires to shovel', helperRows, 'hired'),
      bars('snow.tools', 'What everyone shovels with', toolRows, 'players'),
      list('snow.badges', 'Rarest badges anyone has', badgeRows),
    ]),
    casino,
    ...haven, // the Haven right after the casino (user 12-18)
    market,
    kalanda,
    grass,
    ski,
  ].filter((sec) => sec?.cards.length);

  return { season, season_ends: ends.toISOString(), period_label: `Season ${season} · ${DAY.format(new Date())}`, players: players.length, sections };
}

const GAME_NAME = { blackjack: 'Blackjack', roulette: 'Roulette', wheel: 'The Wheel', poker: 'Poker', rouse: 'Rouse' };
const gameName = (g) => (g.startsWith('slots') ? 'Slots' : GAME_NAME[g] || g);

async function casinoCards(pool, season, byId, award) {
  const [bets] = await pool.query(
    `SELECT character_id, game, stake, payout, net FROM snow_casino_bets WHERE season = ? AND (character_id > 0 OR character_id = ${game.THYMIOS.id})`, [season]);
  const [seats] = await pool.query(
    `SELECT character_id, hands, TIMESTAMPDIFF(SECOND, sat_at, COALESCE(left_at, UTC_TIMESTAMP(3))) AS secs
       FROM snow_poker_sessions WHERE season = ? AND (character_id > 0 OR character_id = ${game.THYMIOS.id})`, [season]);
  const [hands] = await pool.query(
    `SELECT pot, winners, TIMESTAMPDIFF(SECOND, started_at, ended_at) AS secs FROM snow_poker_hands WHERE season = ?`, [season]);
  if (!bets.length && !seats.length) return null;

  // per visible character; the house totals count every real character but NOT the
  // admin practice account (negative id): the ST testing with a huge balance skewed the books (user 12-15)
  const per = new Map();
  const me = (id) => { const p = byId.get(id); if (!p) return null; if (!per.has(id)) per.set(id, { c: p.c, staked: 0, net: 0, bets: 0, best: 0, worst: 0, poker_s: 0, longest: 0, pots: 0, potsWon: 0 }); return per.get(id); };
  const games = new Map();
  // The house's books: poker is players against players (no house, no rake, and a seat is only
  // logged when it stands up), so it stays out of staked / paid out / edge and the per-game list.
  let staked = 0, net = 0, payouts = 0, topWin = null;
  const houseStake = new Map(); // character -> snow wagered against the house, for the concentration line
  for (const b of bets) {
    const stake = Number(b.stake) || 0, n = Number(b.net) || 0;
    if (b.game !== 'poker') {
      staked += stake; net += n; payouts += Number(b.payout) || 0;
      const g = gameName(b.game);
      const gm = games.get(g) || { staked: 0, n: 0, net: 0 };
      gm.staked += stake; gm.n++; gm.net += n; games.set(g, gm);
      houseStake.set(b.character_id, (houseStake.get(b.character_id) || 0) + stake);
      if (n > (topWin?.n || 0)) topWin = { n, game: g, id: b.character_id };
    }
    const p = me(b.character_id);
    if (!p) continue;
    p.staked += stake; p.net += n; p.bets++;
    p.best = Math.max(p.best, n); p.worst = Math.min(p.worst, n);
  }
  let pokerSecs = 0;
  for (const s of seats) {
    const secs = Number(s.secs) || 0;
    pokerSecs += secs;
    const p = me(s.character_id);
    if (p) { p.poker_s += secs; p.longest = Math.max(p.longest, secs); }
  }
  let biggestPot = 0, handSecs = 0;
  for (const h of hands) {
    biggestPot = Math.max(biggestPot, Number(h.pot) || 0);
    handSecs += Number(h.secs) || 0;
    let ws = [];
    try { ws = JSON.parse(h.winners) || []; } catch { /* a bad row only loses its pot */ }
    for (const w of ws) { const p = me(w.c); if (p) { p.potsWon++; p.pots = Math.max(p.pots, Number(w.amount) || 0); } }
  }

  const all = [...per.values()];
  const rank = (k, sign = 1) => all.filter((p) => sign * p[k] > 0).sort((a, b) => sign * (b[k] - a[k])).map((p) => ({ c: p.c, n: p[k] }));
  const gamers = new Set(bets.map((b) => b.character_id));
  const topTwo = staked > 0 ? Math.round(([...houseStake.values()].sort((a, b) => b - a).slice(0, 2).reduce((a, v) => a + v, 0) / staked) * 100) : 0;
  const signed = (n) => `${n >= 0 ? '+' : '-'}${big(Math.abs(n))}`;
  const houseGames = [...games].map(([label, g]) => ({ label, house: -g.net, staked: g.staked, n: g.n })).sort((a, b) => b.house - a.house);
  return section('casino', "Mike's Casino", 'fa-dice', [
    hero('snow.casino.staked', 'Χιόνι που παίχτηκε στο καζίνο', big(staked),
      net >= 0 ? `the players are up ${big(net)}. Handro is furious.` : `the house kept ${big(-net)}. Mike says thank you.`),
    tiles('snow.casino.house', "The house's books", [
      { label: 'House profit', value: signed(-net), sub: net > 0 ? 'the players are winning' : 'Mike keeps it' },
      { label: 'Paid out to players', value: big(payouts), sub: staked > 0 ? `${Math.round((payouts / staked) * 1000) / 10}% of what was wagered` : null },
      { label: 'House edge', value: staked > 0 ? `${Math.round((-net / staked) * 1000) / 10}%` : '-', sub: 'profit per snow wagered' },
      ...(topWin ? [{ label: 'Biggest single win', value: `+${big(topWin.n)}`, sub: `${byId.get(topWin.id)?.c.name || 'Kindred'} at ${topWin.game}${net > 0 ? `: ${Math.round((topWin.n / net) * 100)}% of the players' total gain` : ''}` }] : []),
      ...(topTwo ? [{ label: 'Wagered by the top 2', value: `${topTwo}%`, sub: 'a few huge bets can outrun the edge' }] : []),
    ]),
    list('snow.casino.housegames', 'House profit per game', houseGames.map((g) => ({ name: `${g.label} (${num(g.n)} bets)`, value: signed(g.house) }))),
    tiles('snow.casino.tiles', 'At the tables', [
      { label: 'Bets placed', value: num(bets.length) },
      { label: 'Gamblers', value: num(gamers.size) },
      { label: 'Poker hands dealt', value: num(hands.length), sub: hands.length ? `${Math.round(handSecs / hands.length)} s a hand` : null },
      { label: 'Poker seats taken', value: num(seats.length), sub: seats.length ? `${hours(pokerSecs / seats.length)} a sitting` : null },
      { label: 'Time at the poker tables', value: hours(pokerSecs) },
      { label: 'Biggest pot', value: big(biggestPot) },
    ]),
    award('snow.casino.a.gambler', 'Biggest gambler', 'fa-dice', rank('staked'), (n) => `${big(n)} snow on the felt`),
    award('snow.casino.a.winner', 'Broke the bank', 'fa-crown', rank('net'), (n) => `up ${big(n)}. Handro wants a word.`),
    award('snow.casino.a.loser', 'The house thanks you', 'fa-droplet', rank('net', -1), (n) => `down ${big(-n)}. Mike's birthday present.`),
    award('snow.casino.a.hit', 'Biggest single win', 'fa-star', rank('best'), (n) => `+${big(n)} in one go`),
    award('snow.casino.a.ouch', 'Most painful single bet', 'fa-triangle-exclamation', rank('worst', -1), (n) => `${big(-n)} gone in one go`),
    award('snow.casino.a.regular', 'Lives at the casino', 'fa-clock', rank('bets'), (n) => `${num(n)} bets`),
    award('snow.casino.a.shark', 'Poker shark', 'fa-chess-rook', rank('potsWon'), (n) => `${num(n)} pots won`),
    award('snow.casino.a.pot', 'Biggest pot taken', 'fa-burst', rank('pots'), (n) => `${big(n)} in one hand`),
    award('snow.casino.a.marathon', 'Longest sitting', 'fa-clock', rank('longest'), (n) => `${hours(n)} at one poker table`),
    bars('snow.casino.games', 'Bets per game', [...games].sort((a, b) => b[1].n - a[1].n).map(([label, g]) => ({ label, value: g.n })), 'bets'),
    bars('snow.casino.wagered', 'Who wagered the most', rank('staked').slice(0, 15).map((e) => ({ label: e.c.name, user: e.c.user, value: e.n })), 'snow'),
    list('snow.casino.net', 'Up and down', all.filter((p) => p.net).sort((a, b) => b.net - a.net).slice(0, 15)
      .map((p) => ({ name: p.c.name, user: p.c.user, value: `${p.net >= 0 ? '+' : '-'}${big(Math.abs(p.net))}` }))),
  ]);
}

// The Christmas stock market (snow_market_trades): visible characters only (byId); never a Touchstone's name
// (the trades table never stores one). net = what the market moved a player's board total by.
async function marketCards(pool, season, byId, award) {
  // ΕΣΠΑ (the admin, negative id, unlimited snow) is kept out of the floor's totals and counted on its own line
  const own = `(character_id > 0 OR character_id = ${game.THYMIOS.id})`;
  const [rows] = await pool.query(`SELECT character_id, kind, ticker, snow, net, detail FROM snow_market_trades WHERE season = ? AND ${own}`, [season]);
  const [[espa]] = await pool.query(
    `SELECT COUNT(*) AS trades, COALESCE(SUM(snow), 0) AS vol FROM snow_market_trades WHERE season = ? AND kind IN ('buy', 'sell') AND NOT ${own}`, [season]);
  const [[gave]] = await pool.query(
    `SELECT COUNT(*) AS n, COALESCE(SUM(amount), 0) AS snow FROM snow_gifts WHERE season = ? AND from_char < 0 AND from_char <> ${game.THYMIOS.id}`, [season]);
  if (!rows.length && !Number(espa.trades) && !Number(gave.n)) return null;
  // bankruptcies live in the market's own state (one has no row of its own when nobody held the company)
  const [[mrow]] = await pool.query('SELECT state FROM snow_market WHERE season = ?', [season]);
  let state = {};
  try { state = mrow ? JSON.parse(mrow.state) : {}; } catch { state = {}; }
  const busts = state.busts || [], events = state.events || [];
  const crashes = events.filter((e) => !e.t);
  const per = new Map();
  const me = (id) => { const p = byId.get(id); if (!p) return null; if (!per.has(id)) per.set(id, { c: p.c, vol: 0, net: 0, trades: 0, gifts: 0, divs: 0, followers: 0, lent: 0, insured: 0, wiped: 0 }); return per.get(id); };
  const tick = new Map();
  const tk = (t) => tick.get(t) || tick.set(t, { vol: 0, gifts: 0, buys: 0 }).get(t);
  let vol = 0, gifts = 0, wished = 0, founded = [], bonds = 0, policies = 0;
  for (const r of rows) {
    const snow = Number(r.snow) || 0, n = Number(r.net) || 0;
    let d = null; try { d = r.detail ? JSON.parse(r.detail) : null; } catch { /* a bad row loses its detail */ }
    const p = me(r.character_id);
    if (r.kind === 'buy' || r.kind === 'sell') { vol += snow; if (r.ticker) { tk(r.ticker).vol += snow; if (r.kind === 'buy') tk(r.ticker).buys++; } if (p) { p.vol += snow; p.trades++; } }
    if (['sell', 'unfollow', 'close', 'delist', 'redeem', 'bust', 'recovery', 'insured', 'repaid'].includes(r.kind) && p) p.net += n;
    if (r.kind === 'bond') { bonds++; if (p) p.lent += snow; }
    if (r.kind === 'insure') policies++;
    if (r.kind === 'insured' && p) p.insured += snow;
    if (r.kind === 'bust' && p) p.wiped -= n;
    if (r.kind === 'gift') { gifts++; if (d?.wished) wished++; if (r.ticker) tk(r.ticker).gifts++; if (p) p.gifts++; }
    if (r.kind === 'div' && p) p.divs += snow;
    if (r.kind === 'follow' && d?.lead != null) { const l = me(Number(d.lead)); if (l) l.followers++; }
    if (r.kind === 'found' && p) founded.push({ name: `${d?.name || r.ticker} (${r.ticker})`, by: p.c.name, user: p.c.user, value: big(snow) });
  }
  const all = [...per.values()];
  const rank = (k, sign = 1) => all.filter((p) => sign * p[k] > 0).sort((a, b) => sign * (b[k] - a[k])).map((p) => ({ c: p.c, n: p[k] }));
  return section('market', 'Χρηματιστήριο του Αγίου Κάιν', 'fa-chart-line', [
    hero('snow.market.vol', 'Χιόνι που άλλαξε χέρια στο χρηματιστήριο', big(vol), `${num(gifts)} Christmas gifts bought, ${num(wished)} of them exactly what was wished for.`),
    tiles('snow.market.tiles', 'On the floor', [
      { label: 'Trades', value: num(rows.filter((r) => r.kind === 'buy' || r.kind === 'sell').length) },
      { label: 'Traders', value: num(new Set(rows.filter((r) => r.kind === 'buy').map((r) => r.character_id)).size) },
      { label: 'Companies founded', value: num(founded.length) },
      { label: 'Follow accounts opened', value: num(rows.filter((r) => r.kind === 'follow').length) },
      { label: 'Bonds bought', value: num(bonds) },
      { label: 'Insurance policies', value: num(policies) },
      { label: 'Bankruptcies', value: num(busts.length) },
      { label: 'Company headlines', value: num(events.length - crashes.length), sub: `${num(events.filter((e) => e.t && e.pct > 0).length)} up, ${num(events.filter((e) => e.t && e.pct < 0).length)} down` },
      { label: 'Crashes and rallies', value: num(crashes.length), sub: `${num(crashes.filter((e) => e.pct < 0).length)} crashes` },
      { label: 'ΑΑΔΕ took (5% of everything)', value: big(state.aade || 0) },
      { label: 'ΕΣΠΑ traded', value: big(Number(espa.vol)), sub: `${num(Number(espa.trades))} trades, not in the totals above` },
      { label: 'ΕΣΠΑ donated', value: big(Number(gave.snow)), sub: `${num(Number(gave.n))} gifts` },
    ]),
    award('snow.market.a.wolf', 'The Wolf of Σοφοκλέους', 'fa-crown', rank('net'), (n) => `up ${big(n)} on the board`),
    award('snow.market.a.crash', 'Bought high, sold low', 'fa-arrow-trend-down', rank('net', -1), (n) => `down ${big(-n)}`),
    award('snow.market.a.volume', 'Never left the floor', 'fa-chart-line', rank('vol'), (n) => `${big(n)} traded`),
    award('snow.market.a.guru', 'Everybody follows', 'fa-people-group', rank('followers'), (n) => `${num(n)} follow accounts`),
    award('snow.market.a.santa', 'Santa Caine\'s helper', 'fa-gift', rank('gifts'), (n) => `${num(n)} gifts for the people who matter`),
    award('snow.market.a.divs', 'Lives off dividends', 'fa-coins', rank('divs'), (n) => `${big(n)} in dividends`),
    award('snow.market.a.bonds', 'Safe as houses', 'fa-landmark', rank('lent'), (n) => `${big(n)} lent in bonds`),
    award('snow.market.a.insured', 'Saw it coming', 'fa-umbrella', rank('insured'), (n) => `${big(n)} paid by the insurance`),
    award('snow.market.a.wiped', 'Went down with the ship', 'fa-ship', rank('wiped'), (n) => `${big(n)} lost in bankruptcies`),
    bars('snow.market.gifts', 'Gifts sold per company', [...tick].filter(([, t]) => t.gifts).sort((a, b) => b[1].gifts - a[1].gifts).map(([label, t]) => ({ label, value: t.gifts })), 'gifts'),
    bars('snow.market.volume', 'Most traded stocks', [...tick].filter(([, t]) => t.vol).sort((a, b) => b[1].vol - a[1].vol).slice(0, 15).map(([label, t]) => ({ label, value: t.vol })), 'snow'),
    list('snow.market.founded', 'Companies founded', founded.map((f) => ({ name: `${f.name}, ${f.by}`, user: f.user, value: f.value }))),
    list('snow.market.busts', 'Bankruptcies', busts.map((b) => ({ name: `${b.name} (${b.t})`, value: new Date(b.ms).toISOString().slice(0, 16).replace('T', ' ') }))),
  ]);
}

// Κάλαντα: one row per song started (snow_carol_runs). Singers are visible characters
// only (byId); doors only the visible ones today (carolHosts), so a hidden NPC never shows.
async function carolCards(pool, season, byId, award, doors, WHEN) {
  const [runs] = await pool.query(
    `SELECT character_id, host, song, speed, part, grade, hits, tiles, encore, score, perfect, reward, first_treat, again, orn_new, expired,
            DATE_FORMAT(started_at, '%Y-%m-%dT%H:%i:%s.%fZ') AS s, DATE_FORMAT(ended_at, '%Y-%m-%dT%H:%i:%s.%fZ') AS e
       FROM snow_carol_runs WHERE season = ? AND practice = 0 ORDER BY started_at, id`, [season]); // practice is tracked, never counted
  // the παρέες (12-22): how many sang together, how the doors answered
  const [grp] = await pool.query(
    `SELECT g.solo, g.answer, g.answered_by, (SELECT COUNT(*) FROM snow_carol_parts p WHERE p.group_id = g.id AND p.done_at IS NOT NULL) AS voices,
            (SELECT COALESCE(SUM(p.treat), 0) FROM snow_carol_parts p WHERE p.group_id = g.id) AS treat
       FROM snow_carol_groups g WHERE g.season = ?`, [season]);
  const [[prac]] = await pool.query('SELECT COUNT(*) AS n FROM snow_carol_runs WHERE season = ? AND practice = 1', [season]);
  const mine = runs.filter((r) => byId.has(r.character_id));
  if (!mine.length) return null;
  const doorName = new Map(doors.map((d) => [d.key, d.name]));
  const songName = (id) => (String(id).startsWith('h:') ? `Κάλαντα για ${doorName.get(String(id).slice(2)) || '...'}` : carols.SONG_BY_ID.get(id)?.title || id);
  const speedName = (i) => carols.SPEEDS[i]?.name || String(i);
  const STANDARD = carols.SONGS.length;
  const GOOD = new Set(['S', 'A', 'B']);

  const per = new Map();
  const me = (id) => {
    if (!per.has(id)) {
      per.set(id, { c: byId.get(id).c, sung: 0, left: 0, best: 0, bestRun: null, doors: new Set(), songs: new Set(), perfect: 0, encoreMax: 0,
        encore: 0, treats: 0, again: 0, frenzy: 0, topSpeed: -1, secs: 0, nights: new Set() });
    }
    return per.get(id);
  };
  const hosts = new Map(); // door key -> { visits, singers, snow }
  const songs = new Map(), grades = new Map(), speeds = new Map(), perNight = new Map(), partsSung = new Map();
  const grid = Array.from({ length: 7 }, () => Array(24).fill(0));
  let sung = 0, left = 0, treats = 0, encoreNotes = 0, perfects = 0, secs = 0, firstSong = null, firstS = null, firstPerfect = null;
  for (const r of mine) {
    const p = me(r.character_id);
    const at = Date.parse(r.s);
    const t = athens(at);
    if (!r.grade) { p.left++; left++; continue; } // started, never finished
    const dur = r.e ? Math.max(0, (Date.parse(r.e) - at) / 1000) : 0;
    sung++; p.sung++;
    p.nights.add(t.day);
    p.doors.add(r.host);
    if (!String(r.song).startsWith('h:') && r.grade !== 'F') p.songs.add(r.song);
    p.perfect += r.perfect ? 1 : 0; perfects += r.perfect ? 1 : 0;
    p.encore += Number(r.encore) || 0; encoreNotes += Number(r.encore) || 0;
    p.encoreMax = Math.max(p.encoreMax, Number(r.encore) || 0);
    p.treats += Number(r.reward) || 0; treats += Number(r.reward) || 0;
    p.again += r.again ? 1 : 0;
    if (GOOD.has(r.grade)) { p.topSpeed = Math.max(p.topSpeed, Number(r.speed)); if (Number(r.speed) === carols.SPEEDS.length - 1) p.frenzy++; }
    if (!r.expired) { p.secs += dur; secs += dur; }
    if (Number(r.score) > p.best) { p.best = Number(r.score); p.bestRun = { song: r.song, speed: Number(r.speed), at }; }
    if (!firstSong) firstSong = { p, at };
    if (!firstS && r.grade === 'S') firstS = { p, at };
    if (!firstPerfect && r.perfect) firstPerfect = { p, at };
    if (doorName.has(r.host)) {
      const h = hosts.get(r.host) || { visits: 0, singers: new Set(), snow: 0 };
      h.visits++; h.singers.add(r.character_id); h.snow += Number(r.reward) || 0;
      hosts.set(r.host, h);
    }
    const sk = String(r.song).startsWith('h:') ? 'own' : r.song;
    songs.set(sk, (songs.get(sk) || 0) + 1);
    grades.set(r.grade, (grades.get(r.grade) || 0) + 1);
    partsSung.set(r.part || 'melody', (partsSung.get(r.part || 'melody') || 0) + 1);
    speeds.set(Number(r.speed), (speeds.get(Number(r.speed)) || 0) + 1);
    perNight.set(t.day, (perNight.get(t.day) || 0) + 1);
    grid[t.dow][t.hour] += 1;
  }

  const all = [...per.values()];
  const rank = (f) => all.map((p) => ({ c: p.c, n: f(p), p })).filter((e) => e.n > 0).sort((a, b) => b.n - a.n);
  const firstCard = (id, title, icon, f, what) => (f ? { id, kind: 'award', title, icon, name: f.p.c.name, user: f.p.c.user, value: `${what}, ${WHEN.format(f.at)}` } : null);
  const scores = mine.filter((r) => r.grade && Number(r.score) > 0).sort((a, b) => b.score - a.score || Date.parse(a.s) - Date.parse(b.s)).slice(0, 10);
  const SHORT = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' });
  const days = [...perNight.keys()].sort();
  const hostRows = [...hosts].sort((a, b) => b[1].visits - a[1].visits).slice(0, 15);
  const recent = mine.slice(-25).reverse();
  return section('carols', 'Κάλαντα', 'fa-bell', [
    hero('snow.carols.sung', 'Κάλαντα που ειπώθηκαν', num(sung), `by ${num(all.filter((p) => p.sung).length)} carollers at ${num(hosts.size)} doors`),
    tiles('snow.carols.tiles', 'Door to door', [
      { label: 'Songs sung', value: num(sung), sub: left ? `${num(left)} more started and left` : null },
      { label: 'Carollers', value: num(all.filter((p) => p.sung).length) },
      { label: 'Doors sung at', value: num(hosts.size), sub: `of ${num(doors.length)} doors` },
      { label: 'Snow given as treats', value: big(treats) },
      { label: 'Time singing', value: hours(secs) },
      { label: 'Perfect songs', value: num(perfects), sub: 'not one note missed' },
      { label: 'Encore notes', value: num(encoreNotes), sub: '"Ξανά!"' },
    ]),
    tiles('snow.carols.parea', 'Παρέες', (() => {
      const sung = grp.filter((g) => Number(g.voices) > 0);
      const together = sung.filter((g) => Number(g.voices) > 1);
      const by = (f) => num(sung.filter(f).length);
      return [
        { label: 'Performances', value: num(sung.length), sub: `${num(together.length)} by a παρέα of 2+` },
        { label: 'Full παρέες', value: by((g) => Number(g.voices) >= 4), sub: 'all four parts' },
        { label: 'Doors opened', value: by((g) => g.answer === 'open' || g.answer === 'encore'), sub: `${by((g) => g.answer === 'encore')} asked for more` },
        { label: 'Doors shut', value: by((g) => g.answer === 'shut') },
        { label: 'Answered by the host', value: by((g) => g.answered_by === 'host'), sub: `${by((g) => g.answered_by === 'auto')} answered themselves` },
        { label: 'Door treats', value: big(sung.reduce((t, g) => t + Number(g.treat || 0), 0)) },
        { label: 'Practice songs', value: num(Number(prac.n) || 0), sub: 'never paid' },
      ];
    })()),
    award('snow.carols.a.best', 'Υψηλότερο σκορ', 'fa-crown', rank((p) => p.best),
      (n, e) => `${num(n)} points, ${songName(e.p.bestRun.song)} at ${speedName(e.p.bestRun.speed)}`),
    award('snow.carols.a.most', 'Δεν σταματάει να τραγουδάει', 'fa-bell', rank((p) => p.sung), (n) => `${num(n)} songs`),
    award('snow.carols.a.doors', 'Χτύπησε όλη τη γειτονιά', 'fa-map', rank((p) => p.doors.size), (n) => `${num(n)} different doors`),
    award('snow.carols.a.songs', 'Όλο το ρεπερτόριο', 'fa-star', rank((p) => p.songs.size), (n) => `${n} of ${STANDARD} carols sung`),
    award('snow.carols.a.frenzy', 'Φρενίτιδα', 'fa-burst', rank((p) => p.frenzy), (n) => `${num(n)} songs at the fastest speed, B or better`),
    award('snow.carols.a.perfect', 'Ούτε μία φάλτσα', 'fa-wand-magic-sparkles', rank((p) => p.perfect), (n) => `${num(n)} perfect songs`),
    award('snow.carols.a.encore', 'Ξανά! Ξανά!', 'fa-bullhorn', rank((p) => p.encoreMax), (n) => `${num(n)} encore notes in one song`),
    award('snow.carols.a.again', 'Ξαναχτυπάει την ίδια πόρτα', 'fa-rotate', rank((p) => p.again), (n) => `${num(n)} songs at a door that already paid tonight`),
    award('snow.carols.a.treats', 'Τα πιο πολλά κεράσματα', 'fa-handshake', rank((p) => p.treats), (n) => `${big(n)} snow in treats`),
    award('snow.carols.a.time', 'Ώρες στα σκαλιά', 'fa-clock', rank((p) => p.secs), (n) => hours(n)),
    award('snow.carols.a.nights', 'Κάθε βράδυ στον δρόμο', 'fa-moon', rank((p) => p.nights.size), (n) => `${num(n)} carol nights`),
    firstCard('snow.carols.f.first', 'Τα πρώτα κάλαντα', 'fa-rocket', firstSong, 'sang first'),
    firstCard('snow.carols.f.s', 'Το πρώτο S', 'fa-star', firstS, 'first S grade'),
    firstCard('snow.carols.f.perfect', 'Το πρώτο τέλειο', 'fa-wand-magic-sparkles', firstPerfect, 'first perfect song'),
    list('snow.carols.scores', 'High scores', scores.map((r) => {
      const p = byId.get(r.character_id).c;
      return { name: p.name, user: p.user, value: `${num(r.score)} · ${r.grade} · ${songName(r.song)} · ${speedName(Number(r.speed))} · ${WHEN.format(Date.parse(r.s))}` };
    })),
    list('snow.carols.complete', `Sang all ${STANDARD} carols`, all.filter((p) => p.songs.size >= STANDARD).map((p) => ({ name: p.c.name, user: p.c.user, value: `${p.sung} songs` }))),
    list('snow.carols.hosts', 'Most visited doors', hostRows.map(([k, h]) => ({ name: doorName.get(k), value: `${num(h.visits)} songs by ${num(h.singers.size)} · ${big(h.snow)} snow` }))),
    list('snow.carols.recent', 'Latest songs', recent.map((r) => {
      const p = byId.get(r.character_id).c;
      const door = doorName.get(r.host) || 'a door';
      return { name: p.name, user: p.user, value: r.grade
        ? `${door} · ${songName(r.song)} · ${speedName(Number(r.speed))} · ${r.grade} ${num(r.score)}${r.reward > 0 ? ` · +${big(r.reward)}` : ''} · ${WHEN.format(Date.parse(r.s))}`
        : `${door} · left mid-song · ${WHEN.format(Date.parse(r.s))}` };
    })),
    bars('snow.carols.songs', 'Which carols', [...songs].sort((a, b) => b[1] - a[1]).map(([k, n]) => ({ label: k === 'own' ? "Haven owners' own songs" : songName(k), value: n })), 'songs'),
    bars('snow.carols.parts', 'Which parts', carols.PARTS.filter((x) => partsSung.get(x.id)).map((x) => ({ label: x.name, value: partsSung.get(x.id) })), 'songs'),
    bars('snow.carols.grades', 'Grades', ['S', 'A', 'B', 'C', 'F'].filter((g) => grades.get(g)).map((g) => ({ label: g, value: grades.get(g) })), 'songs'),
    bars('snow.carols.speeds', 'Speeds', [...speeds].sort((a, b) => a[0] - b[0]).map(([i, n]) => ({ label: speedName(i), value: n })), 'songs'),
    bars('snow.carols.who', 'Songs per caroller', rank((p) => p.sung).slice(0, 15).map((e) => ({ label: e.c.name, user: e.c.user, value: e.n })), 'songs'),
    columns('snow.carols.nights', 'Songs per night', days.map((d) => ({ label: SHORT.format(new Date(`${d}T12:00:00Z`)), value: perNight.get(d) }))),
    { id: 'snow.carols.heatmap', kind: 'heatmap', title: 'When Athens goes carolling (songs)', unit: 'songs', rows: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'], grid },
  ]);
}

// The grass day (25 December, routes/snow.js /api/snow/grass): everyone who touched grass, most first,
// with their helpers' work up to `nowMs`, or to the end of the day once it is over.
async function grassPlayers(pool, season, nowMs) {
  const [rows] = await pool.query(
    `SELECT g.character_id, g.stats, c.name, c.user_id
       FROM snow_game g JOIN ${game.CHARS_SQL} c ON c.id = g.character_id
      WHERE g.season = ? AND JSON_VALUE(g.stats, '$.grass') > 0 AND ${game.scoredSql()}`,
    [season]
  );
  const until = Math.min(nowMs, Date.parse(`${season}-12-26T00:05:00+02:00`));
  return rows.map((r) => {
    const s = { stats: game.parseStats(r.stats) };
    game.growGrass(s, until);
    return { id: r.character_id, name: r.name, user: r.user_id > 0 ? r.user_id : null, grass: game.stat(s, 'grass'), tool: game.stat(s, 'grass_tool'),
      clicks: game.stat(s, 'grass_clicks'), play: game.stat(s, 'grass_play_s'), crew: game.GRASS_HELPERS.map((h) => game.grassOwned(s, h.id)) };
  }).sort((a, b) => b.grass - a.grass || a.id - b.id);
}
// Κατάβαση στην Πάρνηθα (services/snowSki.js): everyone who finished a run, best distance first.
async function skiPlayers(pool, season) {
  const [rows] = await pool.query(
    `SELECT g.character_id, JSON_QUERY(g.stats, '$.ski') AS ski, c.name, c.user_id
       FROM snow_game g JOIN ${game.CHARS_SQL} c ON c.id = g.character_id
      WHERE g.season = ? AND JSON_VALUE(g.stats, '$.ski.best') > 0 AND ${game.scoredSql()}`,
    [season]
  );
  return rows.map((r) => {
    const k = game.parseStats(r.ski);
    const n = (x) => Number(x) || 0;
    return { id: r.character_id, name: r.name, user: r.user_id > 0 ? r.user_id : null, best: n(k.best), runs: n(k.runs), metres: n(k.metres), beat: n(k.beat), gates: n(k.gates), score: n(k.score), rodia: n(k.rodia), combo: n(k.combo) };
  }).sort((a, b) => b.best - a.best || a.id - b.id);
}
async function skiCards(pool, season, award) {
  const all = await skiPlayers(pool, season);
  if (!all.length) return null;
  const sum = (k) => all.reduce((a, p) => a + p[k], 0);
  const ranked = (k) => all.filter((p) => p[k] > 0).sort((a, b) => b[k] - a[k]).map((p) => ({ c: { name: p.name, clan: null, user: p.user }, n: p[k] }));
  return section('ski', 'Κατάβαση στην Πάρνηθα', 'fa-moon', [
    hero('snow.s.total', 'Metres skied down Πάρνηθα', num(sum('metres')), `by ${num(all.length)} ${all.length === 1 ? 'vampire' : 'vampires'} racing the sunrise`),
    tiles('snow.s.tiles', 'The slope', [
      { label: 'Runs finished', value: num(sum('runs')) },
      { label: 'Runs ahead of the Θηριάνθρωπος', value: num(sum('beat')), sub: 'he is fine with it' },
      { label: '2-0-2-7 collected', value: num(sum('gates')) },
    ]),
    award('snow.s.score', 'High score', 'fa-star', ranked('score'), (n) => `${num(n)} points in one run`),
    award('snow.s.champ', 'Longest run', 'fa-crown', ranked('best'), (n) => `${num(n)} metres before the sun`),
    award('snow.s.combo', 'Longest combo', 'fa-burst', ranked('combo'), (n) => `${num(n)} things in a row without a fall`),
    award('snow.s.beat', 'More chill than the Θηριάνθρωπος', 'fa-paw', ranked('beat'), (n) => `ahead of him ${num(n)} ${n === 1 ? 'time' : 'times'}`),
    list('snow.s.scores', 'High scores', ranked('score').slice(0, 15).map((e) => ({ name: e.c.name, user: e.c.user, value: num(e.n) }))),
    list('snow.s.board', 'Longest runs', all.slice(0, 15).map((p) => ({ name: p.name, user: p.user, value: `${num(p.best)} m` }))),
    bars('snow.s.runs', 'Runs', ranked('runs').slice(0, 15).map((e) => ({ label: e.c.name, user: e.c.user, value: e.n })), 'runs'),
  ]);
}
async function grassCards(pool, season, now, award, WHEN) {
  const all = (await grassPlayers(pool, season, now.getTime())).map((p) => ({ ...p, hired: p.crew.reduce((a, b) => a + b, 0) }));
  if (!all.length) return null;
  const sum = (k) => all.reduce((a, p) => a + p[k], 0);
  const ranked = (k) => all.filter((p) => p[k] > 0).sort((a, b) => b[k] - a[k]).map((p) => ({ c: { name: p.name, clan: null, user: p.user }, n: p[k] }));
  // who bought each thing first, visible characters only
  const [evs] = await pool.query(
    `SELECT ref, character_id, DATE_FORMAT(at_utc, '%Y-%m-%dT%H:%i:%sZ') AS at FROM snow_events
      WHERE season = ? AND kind IN ('grass_tool', 'grass_helper') ORDER BY at_utc, id`, [season]);
  const byId = new Map(all.map((p) => [p.id, p]));
  const firsts = new Map();
  for (const e of evs) if (byId.has(e.character_id) && !firsts.has(e.ref)) firsts.set(e.ref, e);
  return section('grass', 'Go touch some grass', 'fa-seedling', [
    hero('snow.g.total', 'Blades of grass touched on Christmas Day', big(sum('grass')), `by ${num(all.length)} ${all.length === 1 ? 'vampire' : 'vampires'} who went outside, technically`),
    tiles('snow.g.tiles', 'The grass day', [
      { label: 'Touches', value: num(sum('clicks')) },
      { label: 'Time on the lawn', value: hours(sum('play')) },
      { label: 'Helpers hired', value: num(sum('hired')) },
    ]),
    award('snow.g.champ', 'Touched the most grass', 'fa-crown', ranked('grass'), (n) => `${big(n)} blades`),
    award('snow.g.hands', 'Greenest fingers', 'fa-burst', ranked('clicks'), (n) => `${num(n)} touches`),
    list('snow.g.board', 'Most grass', all.slice(0, 15).map((p) => ({ name: p.name, user: p.user, value: big(p.grass) }))),
    bars('snow.g.clicks', 'Touches', ranked('clicks').slice(0, 15).map((e) => ({ label: e.c.name, user: e.c.user, value: e.n })), 'touches'),
    bars('snow.g.play', 'Minutes on the lawn', ranked('play').slice(0, 15).map((e) => ({ label: e.c.name, user: e.c.user, value: Math.round(e.n / 60) })), 'min'),
    bars('snow.g.helpers', 'Who was hired to graze', game.GRASS_HELPERS.map((h, i) => ({ label: h.name, value: all.reduce((a, p) => a + p.crew[i], 0) })).filter((h) => h.value), 'hired'),
    bars('snow.g.tools', 'What they cut it with', game.GRASS_TOOLS.map((t, i) => ({ label: t.name, value: all.filter((p) => p.tool === i).length })).filter((t) => t.value), 'players'),
    list('snow.g.firsts', 'First to get each one', [...game.GRASS_TOOLS, ...game.GRASS_HELPERS].filter((x) => firsts.has(x.id)).map((x) => {
      const e = firsts.get(x.id), p = byId.get(e.character_id);
      return { name: p.name, user: p.user, value: `${x.name} · ${WHEN.format(Date.parse(e.at))}` };
    })),
  ]);
}

module.exports = { buildSnowStats, grassPlayers, skiPlayers, big };
