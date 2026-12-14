// services/snowStats.js
//
// Admin > Snow: the snow game's season in cards, the same display-ready card
// kinds as Admin > Stats (services/adminStats.js), so the page can tick them
// into the same exported images. Character names only; hidden characters and
// admin practice saves (negative character_id, no characters row) never show.
const game = require('./snowGame');
const { award: baseAward, hero, tiles, bars, columns, list, section, num, athens } = require('./adminStats');

// Clicks and play time only exist from this deploy on (stats.clicks / play_s).
const COUNTING_SINCE = '14 Dec 2026';

const BIG = [[1e33, 'decillion'], [1e30, 'nonillion'], [1e27, 'octillion'], [1e24, 'septillion'], [1e21, 'sextillion'],
  [1e18, 'quintillion'], [1e15, 'quadrillion'], [1e12, 'trillion'], [1e9, 'billion'], [1e6, 'million']];
function big(n) {
  n = Number(n) || 0;
  if (n >= 1e36) return n.toExponential(2);
  for (const [v, name] of BIG) if (n >= v) return `${(Math.floor((n / v) * 100) / 100).toLocaleString('en-US')} ${name}`;
  return Math.floor(n).toLocaleString('en-US');
}
function hours(secs) {
  const m = Math.round(secs / 60);
  return m < 60 ? `${m} min` : `${Math.floor(m / 60)} h ${String(m % 60).padStart(2, '0')} min`;
}
const DAY = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'Europe/Athens' });

async function buildSnowStats(pool, now = new Date()) {
  const season = game.seasonKey(now);
  const ends = game.seasonEnd(season);
  const [rows] = await pool.query(
    `SELECT g.total, g.balance, g.tool, g.helpers, g.upgrades, g.achievements, g.stats, g.prestige, g.perks,
            (g.last_golden_at IS NOT NULL) AS unlocked, g.character_id, c.user_id, c.name, c.clan
       FROM snow_game g JOIN characters c ON c.id = g.character_id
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
      c: { name: r.name, clan: null, user: r.user_id || null },
      clan: r.clan || null,
      unlocked: !!r.unlocked,
      total: Number(r.total) || 0,
      balance: Number(r.balance) || 0,
      tool: Number(r.tool) || 0,
      helpers,
      helperCount: Object.values(helpers).reduce((a, b) => a + b, 0),
      upgrades: game.parseList(r.upgrades).length,
      badges: game.parseList(r.achievements),
      perks: game.parseList(r.perks).length,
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
  const firstBadges = game.ACHIEVEMENTS.filter((a) => firsts.has(`badge:${a.id}`))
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
      award('snow.a.badges', 'Badge collector', 'fa-star', players.map((p) => ({ c: p.c, n: p.badges.length })).filter((e) => e.n).sort((a, b) => b.n - a.n), (n) => `${n} of ${game.ACHIEVEMENTS.length} badges`),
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
  ].filter((sec) => sec.cards.length);

  return { season, season_ends: ends.toISOString(), period_label: `Season ${season} · ${DAY.format(new Date())}`, players: players.length, sections };
}

module.exports = { buildSnowStats };
