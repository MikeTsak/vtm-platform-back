// services/snowHavenStats.js — the Haven weekend in stat cards, shown on Admin > Snow right after
// Mike's Casino (buildSnowStats appends these sections). Two sources: each player's house (snow_game.stats.ely: spent, earned, the st counters,
// who lives there) and every Haven moment in snow_events ('ely_*': actions from routes/snow.js,
// beefs / friendships / pairs / families / full house / incidents / leavers / dots from
// snowElysium note(), with the game time they happened). Visible active characters only.
const game = require('./snowGame');
const ely = require('./snowElysium');
const { award: baseAward, hero, tiles, bars, list, section, num } = require('./adminStats');
const { big } = require('./snowStats');

const WHEN = new Intl.DateTimeFormat('en-GB', { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZone: 'Europe/Athens' });
const who = (id) => ely.BY_ID.get(id)?.name || id;
const pairName = (ref) => String(ref || '').split('~').map(who).join(' & ');
const roomName = (type) => ely.TYPES[type]?.name || type;
const setName = (id) => ely.SETS.find((x) => x.id === id)?.name || id;
const BLUE_ROSE = 'evander~halanor';
// what each action's amount is: snow paid (cost) or snow received
// refs: a resident for ely_in, a room type for unlock/build, a room id (not worth showing) for the rest
const BUY = { ely_up: 'αναβάθμιση', ely_merge: 'ένωση', ely_glenti: 'γλέντι', ely_haven: 'Haven rating', ely_buyoff: 'Flaw buy-off' };
const buyName = (b) => (b.kind === 'ely_in' ? who(b.ref) : BUY[b.kind] || roomName(b.ref));
const COST = new Set(['ely_unlock', 'ely_build', 'ely_up', 'ely_in', 'ely_glenti', 'ely_haven', 'ely_buyoff', 'ely_merge']);

// strikeId: the current weekend's id (houses of an older weekend are left out); null = any house
async function buildHavenStats(pool, now = new Date(), strikeId = null) {
  const season = game.seasonKey(now);
  const [rows] = await pool.query(
    `SELECT g.character_id, g.stats, c.user_id, c.name
       FROM snow_game g JOIN ${game.CHARS_SQL} c ON c.id = g.character_id
      WHERE g.season = ? AND ${game.activeSql()}`,
    [season]
  );
  const players = [];
  for (const r of rows) {
    const h = game.parseStats(r.stats).ely;
    if (!ely.founded(h) || (strikeId && h.sid !== strikeId)) continue;
    const st = h.st || {};
    const n = (k) => Number(st[k]) || 0;
    players.push({
      id: r.character_id,
      c: { name: r.name, clan: null, user: r.user_id > 0 ? r.user_id : null },
      spent: Number(h.spent) || 0, earned: Number(h.earned) || 0, collected: n('snow'),
      pop: ely.pop(h), beds: ely.beds(h), peak: n('peak'), rooms: h.rooms.length, haven: Number(h.haven) || 0,
      met: (h.met || []).length, hired: n('hired'), fees: n('fees'), built: n('built'), upgrades: n('upgrades'), merges: n('merges'),
      demolished: n('demolished'), evicted: n('evicted'), left: n('left'), trained: n('trained'), glenti: n('glenti'),
      incs: n('inc') + n('rushFail'), stopped: n('out'), taps: n('taps'), raids: n('raids'), collects: n('collects'),
      flaws: n('flaws'), full: n('full'),
      sets: ely.setsOf(h).filter((x) => x.on).map((x) => x.id),
      beefs: 0, friends: 0,
    });
  }
  const byId = new Map(players.map((p) => [p.id, p]));

  const [evs] = await pool.query(
    `SELECT kind, ref, amount, character_id, DATE_FORMAT(at_utc, '%Y-%m-%dT%H:%i:%sZ') AS at FROM snow_events
      WHERE season = ? AND kind LIKE 'ely\\_%' ORDER BY at_utc, id`,
    [season]
  );
  const firsts = new Map(); // 'kind' or 'kind:ref' -> { p, at, ref, amount }
  const counts = (m, k, by = 1) => m.set(k, (m.get(k) || 0) + by);
  const hiredBy = new Map(); // resident -> times admitted
  const builtBy = new Map(); // room type -> built
  const incBy = new Map(); // room type -> incidents
  const leftBy = new Map(); // resident -> left in a shortage
  const beefBy = new Map(); // pair -> houses where it broke out
  let bigBuy = null;
  for (const e of evs) {
    const p = byId.get(e.character_id);
    if (!p) continue;
    const at = Date.parse(e.at);
    const amount = Number(e.amount) || 0;
    for (const key of [e.kind, `${e.kind}:${e.ref}`]) if (!firsts.has(key)) firsts.set(key, { p, at, ref: e.ref, amount });
    if (e.kind === 'ely_beef') { p.beefs += 1; counts(beefBy, e.ref); }
    if (e.kind === 'ely_friend') p.friends += 1;
    if (e.kind === 'ely_in') counts(hiredBy, e.ref);
    if (e.kind === 'ely_build') counts(builtBy, e.ref);
    if (e.kind === 'ely_inc') counts(incBy, e.ref);
    if (e.kind === 'ely_left') counts(leftBy, e.ref);
    if (COST.has(e.kind) && amount > 0 && (!bigBuy || amount > bigBuy.amount)) bigBuy = { p, amount, kind: e.kind, ref: e.ref };
  }

  const card = (id, title, icon, f, what) => (f ? { id, kind: 'award', title, icon, name: f.p.c.name, user: f.p.c.user, value: `${what(f)}, ${WHEN.format(f.at)}` } : null);
  const first = (id, title, icon, key, what) => card(id, title, icon, firsts.get(key), what);
  const firstsOf = (kind, label) => [...firsts].filter(([k]) => k.startsWith(`${kind}:`))
    .sort((a, b) => a[1].at - b[1].at)
    .map(([, f]) => ({ name: f.p.c.name, user: f.p.c.user, value: `${label(f.ref)} · ${WHEN.format(f.at)}` }));

  const ranked = (k, dir = 1) => players.filter((p) => p[k] > 0).sort((a, b) => dir * (b[k] - a[k])).map((p) => ({ c: p.c, n: p[k] }));
  const award = (id, title, icon, rows, value) => {
    const a = baseAward(id, title, icon, rows, value);
    if (a && rows.filter((e) => e.n === rows[0].n).length === 1) a.user = rows[0].c.user;
    return a;
  };
  const barsOf = (k, max = 15) => ranked(k).slice(0, max).map((e) => ({ label: e.c.name, user: e.c.user, value: Math.round(e.n) }));
  const mapBars = (m, label, max = 15) => [...m].sort((a, b) => b[1] - a[1]).slice(0, max).map(([k, v]) => ({ label: label(k), value: v }));
  const sum = (k) => players.reduce((a, p) => a + p[k], 0);
  for (const p of players) p.net = p.earned + p.collected - p.spent;
  if (!players.length) return { season, players: 0, sections: [] };

  const sections = [
    section('haven', 'Το Haven', 'fa-house-chimney', [
      hero('snow.h.spent', 'Χιόνι που χάλασαν στα Havens', big(sum('spent')),
        `${num(players.length)} ${players.length === 1 ? 'Haven' : 'Havens'}, ${num(sum('hired'))} ένοικοι, ${num(sum('built'))} δωμάτια`),
      tiles('snow.h.tiles', 'Το Σαββατοκύριακο σε νούμερα', [
        { label: 'Havens', value: num(players.length) },
        { label: 'Ένοικοι μέσα τώρα', value: num(sum('pop')) },
        { label: 'Δωμάτια', value: num(sum('rooms')) },
        { label: 'Καβγάδες', value: num(sum('beefs')), sub: 'ζευγάρια που τα έσπασαν' },
        { label: 'Φιλίες', value: num(sum('friends')) },
        { label: 'Περιστατικά', value: num(sum('incs')), sub: `${num(sum('stopped'))} σταμάτησαν` },
        { label: 'Έφυγαν πεινασμένοι', value: num(sum('left')) },
        { label: 'Τελείες που κέρδισαν', value: num(sum('trained')) },
        { label: 'Μαζεμένο χιόνι', value: big(sum('collected')) },
      ]),
    ]),
    section('haven.firsts', 'Haven: Οι πρώτοι', 'fa-rocket', [
      first('snow.h.f.found', 'Το πρώτο Haven', 'fa-house-chimney', 'ely_found', () => 'άνοιξε πρώτο'),
      first('snow.h.f.build', 'Το πρώτο δωμάτιο', 'fa-hammer', 'ely_build', (f) => roomName(f.ref)),
      first('snow.h.f.in', 'Ο πρώτος ένοικος', 'fa-door-open', 'ely_in', (f) => `${who(f.ref)} μπήκε πρώτος`),
      first('snow.h.f.beef', 'Ο πρώτος καβγάς', 'fa-hand-fist', 'ely_beef', (f) => pairName(f.ref)),
      first('snow.h.f.friend', 'Η πρώτη φιλία', 'fa-handshake', 'ely_friend', (f) => pairName(f.ref)),
      first('snow.h.f.rose', 'Το πρώτο Γαλάζιο Ρόδο', 'fa-gem', `ely_pair:${BLUE_ROSE}`, () => 'Evander & Halanor στο ίδιο δωμάτιο'),
      first('snow.h.f.set', 'Η πρώτη οικογένεια', 'fa-people-group', 'ely_set', (f) => setName(f.ref)),
      first('snow.h.f.full', 'Το πρώτο γεμάτο σπίτι', 'fa-bed', 'ely_full', (f) => `${num(f.amount)} ένοικοι, ούτε ένα άδειο κρεβάτι`),
      first('snow.h.f.inc', 'Το πρώτο περιστατικό', 'fa-fire', 'ely_inc', (f) => roomName(f.ref)),
      first('snow.h.f.left', 'Ο πρώτος που έφυγε', 'fa-person-walking-arrow-right', 'ely_left', (f) => `${who(f.ref)}, πεινασμένος`),
      first('snow.h.f.out', 'Η πρώτη έξωση', 'fa-person-walking-arrow-right', 'ely_out', (f) => who(f.ref)),
      first('snow.h.f.dot', 'Η πρώτη προπόνηση', 'fa-dumbbell', 'ely_dot', (f) => `${who(String(f.ref).split(':')[0])}, ${'•'.repeat(f.amount || 1)}`),
      first('snow.h.f.glenti', 'Το πρώτο γλέντι', 'fa-music', 'ely_glenti', () => 'άρχισε το γλέντι'),
      first('snow.h.f.merge', 'Η πρώτη ένωση', 'fa-object-group', 'ely_merge', () => 'δύο δωμάτια έγιναν ένα'),
      first('snow.h.f.haven', 'Το πρώτο Haven ••', 'fa-arrow-up', 'ely_haven', () => 'ανέβηκε επίπεδο'),
      first('snow.h.f.flaw', 'Το πρώτο Flaw', 'fa-skull', 'ely_flaw', (f) => ely.FLAWS[f.ref]?.name || f.ref),
      list('snow.h.f.rooms', 'Πρώτος σε κάθε δωμάτιο', firstsOf('ely_build', roomName)),
      list('snow.h.f.sets', 'Πρώτος σε κάθε οικογένεια', firstsOf('ely_set', setName)),
      list('snow.h.f.res', 'Πρώτος που έβαλε μέσα τον καθένα', firstsOf('ely_in', who).slice(0, 40)),
    ]),
    section('haven.money', 'Haven: Τα λεφτά', 'fa-coins', [
      award('snow.h.a.spender', 'Τα έκαψε όλα', 'fa-fire', ranked('spent'), (n) => `${big(n)} χιόνι στο Haven`),
      award('snow.h.a.saver', 'Ο πιο τσιγκούνης', 'fa-piggy-bank', ranked('spent', -1), (n) => `μόνο ${big(n)}`),
      award('snow.h.a.earner', 'Το Haven τον πλήρωσε', 'fa-sack-dollar', ranked('collected'), (n) => `${big(n)} χιόνι μαζεμένο`),
      award('snow.h.a.net', 'Βγήκε κερδισμένος', 'fa-arrow-trend-up', ranked('net'), (n) => `+${big(n)} πάνω από όσα έδωσε`),
      bigBuy ? { id: 'snow.h.a.bigbuy', kind: 'award', title: 'Η πιο ακριβή αγορά', icon: 'fa-gem', name: bigBuy.p.c.name, user: bigBuy.p.c.user,
        value: `${big(bigBuy.amount)}: ${buyName(bigBuy)}` } : null,
      award('snow.h.a.fees', 'Πλήρωσε τις περισσότερες εισόδους', 'fa-ticket', ranked('fees'), (n) => `${big(n)} σε εισόδους`),
      bars('snow.h.spent', 'Ποιος χάλασε τα περισσότερα', barsOf('spent'), 'snow'),
      bars('snow.h.collected', 'Ποιος μάζεψε τα περισσότερα', barsOf('collected'), 'snow'),
    ]),
    section('haven.people', 'Haven: Οι ένοικοι', 'fa-users', [
      award('snow.h.a.peak', 'Το μεγαλύτερο σπίτι', 'fa-house', ranked('peak'), (n) => `${num(n)} ένοικοι μαζί`),
      award('snow.h.a.met', 'Συλλέκτης', 'fa-book', ranked('met'), (n) => `${num(n)} διαφορετικοί ένοικοι`),
      award('snow.h.a.beefs', 'Σπίτι με φασαρία', 'fa-hand-fist', ranked('beefs'), (n) => `${num(n)} καβγάδες`),
      award('snow.h.a.friends', 'Σπίτι με αγάπη', 'fa-heart', ranked('friends'), (n) => `${num(n)} φιλίες`),
      award('snow.h.a.full', 'Πάντα γεμάτο', 'fa-bed', ranked('full'), (n) => `γέμισε ${num(n)} ${n === 1 ? 'φορά' : 'φορές'}`),
      award('snow.h.a.left', 'Τους άφησε νηστικούς', 'fa-utensils', ranked('left'), (n) => `${num(n)} έφυγαν από την πείνα`),
      award('snow.h.a.evict', 'Ο σπιτονοικοκύρης', 'fa-person-walking-arrow-right', ranked('evicted'), (n) => `${num(n)} εξώσεις`),
      award('snow.h.a.trained', 'Ο προπονητής', 'fa-dumbbell', ranked('trained'), (n) => `${num(n)} τελείες`),
      award('snow.h.a.glenti', 'Ο γλεντζές', 'fa-music', ranked('glenti'), (n) => `${num(n)} γλέντια`),
      bars('snow.h.hired', 'Ποιους φώναξε η Αθήνα', mapBars(hiredBy, who), 'φορές'),
      bars('snow.h.beefpairs', 'Οι καβγάδες που έγιναν στα περισσότερα σπίτια', mapBars(beefBy, pairName, 10), 'σπίτια'),
      bars('snow.h.leftby', 'Ποιος φεύγει πρώτος όταν πεινάει', mapBars(leftBy, who, 10), 'φορές'),
      list('snow.h.sets', 'Οικογένειες που έκλεισαν', ely.SETS.map((x) => ({ x, n: players.filter((p) => p.sets.includes(x.id)).length }))
        .filter((e) => e.n).sort((a, b) => b.n - a.n).map((e) => ({ name: e.x.name, value: `${e.n} ${e.n === 1 ? 'Haven' : 'Havens'}` }))),
    ]),
    section('haven.rooms', 'Haven: Τα δωμάτια', 'fa-building', [
      award('snow.h.a.builder', 'Ο εργολάβος', 'fa-hammer', ranked('built'), (n) => `${num(n)} δωμάτια`),
      award('snow.h.a.upgrades', 'Αναβαθμίσεις παντού', 'fa-arrow-up', ranked('upgrades'), (n) => `${num(n)} αναβαθμίσεις`),
      award('snow.h.a.merges', 'Γκρέμισε τους τοίχους', 'fa-object-group', ranked('merges'), (n) => `${num(n)} ενώσεις`),
      award('snow.h.a.incs', 'Πάντα κάτι καίγεται', 'fa-fire', ranked('incs'), (n) => `${num(n)} περιστατικά`),
      award('snow.h.a.taps', 'Ο πυροσβέστης', 'fa-fire-extinguisher', ranked('taps'), (n) => `${num(n)} χτυπήματα σε περιστατικά`),
      award('snow.h.a.collects', 'Μαζεύει συνέχεια', 'fa-hand-pointer', ranked('collects'), (n) => `${num(n)} μαζέματα`),
      bars('snow.h.built', 'Τι χτίζει η Αθήνα', mapBars(builtBy, roomName), 'δωμάτια'),
      bars('snow.h.incby', 'Πού γίνονται τα περιστατικά', mapBars(incBy, roomName, 10), 'περιστατικά'),
      bars('snow.h.rooms', 'Τα μεγαλύτερα Havens', barsOf('rooms'), 'δωμάτια'),
    ]),
  ].filter((sec) => sec.cards.length);

  return { season, period_label: `Haven · ${WHEN.format(now)}`, players: players.length, sections };
}

module.exports = { buildHavenStats };
