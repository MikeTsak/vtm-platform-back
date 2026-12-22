// back/services/snowMarket.js
//
// Το Χρηματιστήριο του Αγίου Κάιν: the snow game's Christmas stock market
// (user 12-21). Every clan is a Christmas gift company (Ventrue Toys Α.Ε.,
// Toreador Ateliers...), players can found a gift company of their own, buy
// their Touchstones a Christmas gift from any company, and follow a richer
// player's portfolio. It closes on Christmas (Admin > Snow, app_settings
// snow_market.close_ms): Santa Caine (ο Άγιος Κάιν) delivers the gifts and every
// position is cashed out.
//
// Pure rules, no database: the whole market is one JSON state (snow_market row,
// locked per request by routes/snow.js). Time is lazy like the roulette's:
// every request calls tick(m, now, sig).
//
// Prices (user 12-21: "so it has some point" for every player). Each stock has a log
// price that each minute is pulled toward its fundamental: ln START + gift bumps + ST
// news shocks + live signals from the game (the clan's share of snow cleared, XP spent,
// hunts, messy criticals, casino luck, carols, public news; the city companies' pulses;
// a player company's founder's own pace) + demand, plus noise. Every trade fills at the
// board price and never moves it: balances span 24 orders of magnitude, and any book
// deep enough for the richest player would never move for anyone else. Demand counts
// PLAYERS (each one's latest buy or sell in the last DEMAND_MS), not snow, and is capped
// at DEMAND_MAX, under the ΑΑΔΕ's round trip (SPREAD each way), so a group of friends
// can't pump a stock and sell the top. Everyone wins or loses the same percentage.
//
// Bankruptcy (Πτώχευση): a price at or under BUST_P goes bust. Shareholders lose their
// shares, bondholders get RECOVERY of their bond back, insured holders are paid their
// cover. A clan or city company is relisted at START; a player company leaves the
// board. Bonds (Ομόλογα): lend a company snow at a daily rate fixed when you buy, higher
// the nearer it is to bust; paid at Christmas with the interest (ΑΑΔΕ: SPREAD of the
// interest), or redeemed early (ΑΑΔΕ: SPREAD of everything). Insurance (Ασφάλεια):
// covers what you hold in one company against its bankruptcy until Christmas, the
// premium priced from its risk and the days left. What a bankruptcy pays or costs a
// player waits in their pending account (pend) until their next request: no tick ever
// writes another player's row.
//
// Snow flows (user: profits and losses count on the board, like the casino):
// a buy takes balance; a sale gives balance and moves total by the gain or loss
// against what the shares cost (never below 0). Dividends (half of every gift
// sale, to the company's shareholders) are balance only: they come from other
// players' gifts, and counting them in total would let a rich player turn
// balance into board total by gifting through their own company.
const START = 100; // every stock opens here (an index: one share costs `price` snow)
const TICK_MS = 60_000;
const CATCHUP = 180; // ticks replayed at most per call; a longer gap jumps the rest in one step
const M_EVERY = 5; // a short-chart point every 5 ticks...
const M_KEEP = 288; // ...24 h of them
const H_KEEP = 24 * 21; // hourly points for the whole run
const SPREAD = 0.05; // each way, to the ΑΑΔΕ (user 12-21: "5% off all transactions")
const DEMAND_MS = 6 * 3600e3; // a player's latest trade counts toward demand for 6 hours
const DEMAND_MAX = 0.06; // demand moves the fundamental at most ±6%: under the ~10% round trip
const DEMAND_N = 4; // net buyers for ~76% of that
const BUST_P = 40; // at or under: bankrupt
const RECOVERY = 0.4; // of a bond's principal, when its company goes bust
// ponytail: rates sized for a market of a few days (21-25/12): a safe bond bought 4 days out nets ~+1% after
// the ΑΑΔΕ's two cuts. A market open for weeks would need lower rates.
const BOND_DAY = 0.03; // a safe company's bond: 3% a day...
const BOND_RISK_DAY = 0.07; // ...plus up to 7% a day as it nears bust
const INS_BASE = 0.05; // insurance: 5% of the cover (a healthy company still busts ~5% of the time)...
const INS_RISK_DAY = 0.08; // ...plus up to 8% a day left (more than a risky bond pays: no free insured bond)
const BOND_MAX = 20; // open bonds a player may hold
// Dramatic days (user 12-21: "are we gonna see some dramatic changes"): news that gaps a price at once
const EVENT_PER_DAY = 0.7; // per company: a takeover rumour, a raid, a recall... (simulated: ~1 bankruptcy per 4-day market)
const EVENT_MIN = 0.1; // ...moving it 10%...
const EVENT_MAX = 0.3; // ...to 30%, up or down, at once and for good (nobody trades ahead of it)
const CRASH_PER_DAY = 0.5; // the whole board: a crash or a rally every two days or so...
const CRASH_MIN = 0.12; // ...of 12%...
const CRASH_MAX = 0.25; // ...to 25%
const EVENT_UP = ['φήμες για εξαγορά από ξένο fund.', 'ανάρπαστα τα δώρα στα ράφια.', 'μεγάλη παραγγελία από τον Άγιο Κάιν.', 'κέρδη-ρεκόρ στο τρίμηνο.', 'ουρές έξω από τα καταστήματα για το νέο προϊόν.', 'συμβόλαιο με τον Πρίγκιπα.'];
const EVENT_DOWN = ['έφοδος της ΑΑΔΕ στα γραφεία.', 'ανάκληση προϊόντων λίγο πριν τα Χριστούγεννα.', 'ο διευθυντής εξαφανίστηκε με το ταμείο.', 'απεργία στις αποθήκες.', 'σκάνδαλο στα πρωτοσέλιδα.', 'τα φορτηγά κόλλησαν στο χιόνι.'];
const REVERT = 0.04; // per tick, toward the fundamental (half-life ~17 min)
const NOISE = 0.006; // per tick, ln price
const SHOCK_DECAY = 0.995; // an ST headline fades over hours (half-life ~2.3 h)
const SHOCK_MAX = 0.5; // ±50% per headline
const GIFT_BUMP = 0.01; // every gift sold lifts its company's fundamental 1%
const DIV_SHARE = 0.5; // of a gift's price, to the shareholders...
const DIV_CAP = 0.05; // ...at most 5% of what their shares are worth; the rest goes to the ΑΑΔΕ. A gift costs the
// giver's own 4 hours, and balances span 24 orders of magnitude: uncapped, one rich player's gift paid median
// holders thousands of times their balance (review 12-21).
const GIFT_HOURS = 4; // a gift costs 4 hours of your own production...
const GIFT_MIN = 1000; // ...at least this much
const GIFT_PCT = 0.02; // a gift: +2% production from Christmas to the season's end
const WISH_PCT = 0.05; // the gift they wished for: +5%
const MAX_TOUCH = 5;
const FOUND_FEE = 0.05; // the ΑΑΔΕ's cut of the founding stake: it buys the first shares like any buy (= SPREAD)
const FOUND_MIN = 1000;
const FOUND_SHARE = 0.01; // the founding stake is at least 1% of your balance
const MIN_TRADE = 100;
const NEWS_KEEP = 30;
const FEED_KEEP = 40;
const ESPA = 'ΕΣΠΑ'; // the name routes/snow.js gives the admin's seat
const ESPA_KEEP = 5; // its last moves stay in the feed however busy the floor is: they have their own box

// The clans' Christmas gift companies. `t` is the ticker; tickers of player companies never collide (CLAN_T).
const CLAN_CO = {
  Ventrue: { t: 'VENT', name: 'Ventrue Toys Α.Ε.', products: ['Χρυσό ηλεκτρικό τρενάκι', 'Επιτραπέζιο «Ο Μεγιστάνας»', 'Δερμάτινο ημερολόγιο 2027'] },
  Toreador: { t: 'TORE', name: 'Toreador Ateliers', products: ['Μουσικό κουτί με μπαλαρίνα', 'Μεταξωτό φουλάρι', 'Πορσελάνινη κούκλα'] },
  Tremere: { t: 'TREM', name: 'Tremere Χημικά Σετ', products: ['Σετ «Μικρός Χημικός»', 'Χιονόμπαλα που χιονίζει για πάντα', 'Κρυστάλλινη σφαίρα'] },
  Nosferatu: { t: 'NOSF', name: 'Nosferatu Gadgets', products: ['Walkie-talkie', 'Κιάλια νυχτερινής όρασης', 'Ραδιοφωνάκι τσέπης'] },
  Gangrel: { t: 'GANG', name: 'Gangrel Φιλοζωική', products: ['Λούτρινος λύκος', 'Κρεβατάκι για αδέσποτο', 'Κολάρο με ταυτότητα'] },
  Brujah: { t: 'BRUJ', name: 'Brujah Records', products: ['Δίσκος βινυλίου', 'Ηλεκτρική κιθάρα', 'Δερμάτινο μπουφάν'] },
  Malkavian: { t: 'MALK', name: 'Malkavian Παζλ', products: ['Παζλ 5.000 κομματιών (λείπει ένα)', 'Κουτί με ελατήριο', 'Καλειδοσκόπιο'] },
  Lasombra: { t: 'LASO', name: 'Lasombra Εκκλησιαστικά Είδη', products: ['Ξυλόγλυπτη εικόνα', 'Θυμιατό με λιβάνι', 'Κομποσκοίνι'] },
  Hecata: { t: 'HECA', name: 'Hecata Οικογενειακή Επιχείρηση', products: ['Καλάθι δώρων της οικογένειας', 'Ρολόι τσέπης του παππού', 'Σπιτικό λικέρ'] },
  'The Ministry': { t: 'MINI', name: 'Ministry Σετάκια', products: ['Σετάκι αρωμάτων', 'Σετάκι σοκολατάκια', 'Σετάκι περιποίησης'] },
  'Banu Haqim': { t: 'BANU', name: 'Banu Haqim Σκάκι', products: ['Σκάκι από έβενο', 'Κλεψύδρα', 'Σετ καλλιγραφίας'] },
  Ravnos: { t: 'RAVN', name: 'Ravnos Ταχυδακτυλουργίες', products: ['Τράπουλα μάγου', 'Χαρταετός', 'Καπέλο με κουνέλι'] },
  Salubri: { t: 'SALU', name: 'Salubri Βότανα', products: ['Μελισσοκέρι και σαπούνι', 'Θερμοφόρα', 'Τσάι του βουνού'] },
  Tzimisce: { t: 'TZIM', name: 'Tzimisce Πλαστελίνες', products: ['Πλαστελίνη 24 χρωμάτων', 'Κούκλα που αλλάζει πρόσωπα', 'Σετ γλυπτικής'] },
  Caitiff: { t: 'CAIT', name: 'Caitiff Όλα 1€', products: ['Χριστουγεννιάτικες κάλτσες', 'Μπρελόκ με λαμπάκια', 'Κούπα με τάρανδο'] },
  'Thin-blood': { t: 'THIN', name: 'Thin-blood Αλχημεία', products: ['Λάμπα λάβας', 'Μπρίκι για καφέ', 'Σετ ζαχαρωτών'] },
};
// The city's companies: on the board from the first day whoever plays, each moved by one city-wide
// pulse (routes/snow.js computeSignals: this window against the one before), labelled on the board.
const GEN_CO = { // the user's list (12-21)
  SNOW: { name: 'Εκχιονιστική Αθηνών Α.Ε.', pulse: 'Χιόνι σε όλη την πόλη', products: ['Φτυάρι με φιόγκο', 'Γάντια με γούνα', 'Αντιολισθητικές αλυσίδες'] },
  C777: { name: "Mike's Casino", pulse: 'Τα κέρδη της μπάνκας', products: ['Μάρκες σε δερμάτινη κασετίνα', 'Τράπουλα με χρυσές άκρες', 'Πράσινο γείσο κρουπιέρη'] },
  BLOD: { name: 'Τράπεζα Αίματος', pulse: 'Κυνήγια της νύχτας', products: ['Θερμός πολυτελείας', 'Κρυστάλλινη καράφα', 'Σετ ποτηριών κρασιού'] },
  EPKA: { name: 'Το Κόμμα του Αδμήτου', pulse: 'Η πόλη συζητάει', products: ['Κομματική κονκάρδα', 'Ημερολόγιο του κόμματος 2027', 'Σημαιάκι με το λογότυπο'] },
  KUMU: { name: 'Κουμουνδούρος Ferries', pulse: 'Κόσμος στους δρόμους', products: ['Εισιτήριο για Αίγινα', 'Μακέτα καραβιού', 'Σωσίβιο μαξιλάρι'] },
  ALTR: { name: 'Άλτερ', pulse: 'Κάλαντα στις πόρτες', products: ['Τηλεόραση 14 ιντσών', 'Βίντεο VHS', 'Αντένα ταράτσας'] },
  // more of the city (user 12-21: "stuff that changes according to XP or anything else"), each against the day before
  PYTH: { name: 'Φροντιστήρια Πυθαγόρας', pulse: 'Η πόλη ξοδεύει XP', products: ['Βοήθημα Λατινικών', 'Κασετίνα με μολύβια', 'Εγκυκλοπαίδεια σε 12 τόμους'] },
  SKNT: { name: 'SchreckNet Telecom', pulse: 'Κουβέντα στο SchreckNet', products: ['Κινητό με καπάκι', 'Κάρτα 1000 μονάδων', 'Μόντεμ 56k'] },
  POST: { name: 'Νυχτερινό Ταχυδρομείο', pulse: 'Downtimes στο γραφείο', products: ['Γραμματόσημα συλλογής', 'Δερμάτινος φάκελος', 'Σφραγίδα με βουλοκέρι'] },
  BOON: { name: 'Ενεχυροδανειστήριο Η Χάρη', pulse: 'Χάρες που δόθηκαν', products: ['Σημειωματάριο οφειλών', 'Χρυσό φλουρί', 'Δερμάτινο πορτοφόλι'] },
  KRNS: { name: 'Πλανητάριο ο Κρόνος', pulse: 'Πεφταστέρια πάνω από την Αθήνα', products: ['Τηλεσκόπιο', 'Χάρτης του ουρανού', 'Φωσφοριζέ αστεράκια για το ταβάνι'] }, // user 12-21
  MASQ: { name: 'Ασφάλειες Μασκαράδα', pulse: 'Η Μασκαράδα κρατάει', products: ['Μάσκα βενετσιάνικη', 'Ομπρέλα για τον ήλιο', 'Σκούρα γυαλιά'] },
};
const CLAN_T = new Set([...Object.values(CLAN_CO).map((c) => c.t), ...Object.keys(GEN_CO)]);

// What moves a stock, in Greek for the board. Only PUBLIC things get a label: XP, hunts and
// messy criticals are private, so they move the price but show only as "Φήμες της αγοράς".
const WHY = {
  snow: 'Χιόνι της φατρίας', news: 'Στις ειδήσεις', casino: 'Τύχη στο καζίνο', carols: 'Κάλαντα',
  hidden: 'Φήμες της αγοράς', founder: 'Ο ρυθμός του ιδρυτή', gifts: 'Πωλήσεις δώρων', shock: 'Έκτακτο δελτίο',
};
const PUBLIC_SIG = ['snow', 'news', 'casino', 'carols', 'founder', 'pulse'];
const PRIVATE_SIG = ['xp', 'hunt', 'messy'];

const clip = (x, a) => Math.max(-a, Math.min(a, x));
// The ΑΑΔΕ's 5% of a transaction of `x` snow: counted, and what is left returned.
const aade = (m, x) => { m.aade = (m.aade || 0) + x * SPREAD; return x * (1 - SPREAD); };
const ln = Math.log;

// A fresh market with a company for every clan in `clans` (the clans of the active characters).
function newMarket(clans, now, season) {
  const m = { v: 2, seq: 0, season, created_ms: now, tick_ms: now, n: 0, bid: 0, stocks: {}, pos: {}, news: [], feed: [], busts: [], closed: false };
  addClans(m, clans, now);
  return m;
}
// Lists the clans' companies that turned up and the city's companies, and keeps the listed ones' names
// and gifts in step with the code (a rename reaches a market already running).
function addClans(m, clans, now) {
  for (const clan of clans) {
    const co = CLAN_CO[clan];
    if (!co || m.stocks[co.t]) continue;
    m.stocks[co.t] = stock({ t: co.t, kind: 'clan', clan, name: co.name, products: co.products }, now);
  }
  for (const [t, co] of Object.entries(GEN_CO)) {
    if (!m.stocks[t]) m.stocks[t] = stock({ t, kind: 'gen', name: co.name, products: co.products }, now);
  }
  for (const st of Object.values(m.stocks)) {
    // a city company dropped from the code leaves the board if nobody holds it
    // ponytail: a held one stays listed (unsynced) until Christmas; add a payout here if that ever happens
    if (st.kind === 'gen' && !GEN_CO[st.t] && !st.delisted && !Object.values(m.pos).some((p) => p.h[st.t] || p.follow?.h[st.t])) st.delisted = true;
    const co = st.kind === 'clan' ? CLAN_CO[st.clan] : st.kind === 'gen' ? GEN_CO[st.t] : null;
    if (co) { st.name = co.name; st.products = co.products; if (co.pulse) st.pulse = co.pulse; }
  }
}
const stock = (x, now) => ({ ...x, p: START, open: START, hi: START, lo: START, f: 0, shock: 0, sig: 0, why: [], gifts: 0, sales: 0, divs: 0, vol: 0, flow: {}, busts: 0, m: [START], h: [[now, START]] });
const live = (m) => Object.values(m.stocks).filter((s) => !s.delisted);
const pos = (m, c) => {
  const p = m.pos[c] || (m.pos[c] = { name: '', h: {}, basis: {}, owed: 0, net: 0, trades: 0, follow: null });
  p.bonds ||= []; p.ins ||= {}; p.pend ||= [];
  return p;
};
// 0 at 80% of START and above, 1 at the bust line: what bonds pay and insurance costs
const risk = (st) => Math.max(0, Math.min(1, (0.8 * START - st.p) / (0.8 * START - BUST_P)));
// Demand: net players buying (+1) or selling (-1) as their latest trade in the last DEMAND_MS.
function demandOf(st, now) {
  let n = 0;
  for (const [c, [ms, dir]] of Object.entries(st.flow || {})) {
    if (now - ms > DEMAND_MS) delete st.flow[c]; else n += dir;
  }
  return DEMAND_MAX * Math.tanh(n / DEMAND_N);
}

// The fundamental's live part from the game (routes/snow.js marketSignals): sig[ticker] = { key: z }.
// Weights turn each signal into a ln-price offset.
const W = { snow: 0.12, xp: 0.1, news: 0.06, casino: 0.05, carols: 0.05, hunt: 0.06, messy: 0.08, founder: 0.25, pulse: 0.15 };
function sigOffset(z = {}) {
  let sum = 0;
  for (const [k, w] of Object.entries(W)) sum += w * clip(Number(z[k]) || 0, 1.5);
  return sum;
}
// Labels for the board: the public signals that move it most, then one for the private ones.
function whyOf(st, z = {}, dem = 0) {
  const parts = PUBLIC_SIG.map((k) => [k, W[k] * clip(Number(z[k]) || 0, 1.5)]);
  const hidden = PRIVATE_SIG.reduce((a, k) => a + W[k] * clip(Number(z[k]) || 0, 1.5), 0);
  parts.push(['hidden', hidden], ['gifts', st.f], ['shock', st.shock], ['demand', dem]);
  const label = (k, v) => (k === 'pulse' ? st.pulse : k === 'demand' ? (v > 0 ? 'Περισσότεροι αγοραστές' : 'Περισσότεροι πωλητές') : WHY[k]);
  return parts.filter(([, v]) => Math.abs(v) >= 0.01).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1])).slice(0, 3)
    .map(([k, v]) => ({ k, label: label(k, v), up: v > 0 }));
}

function gauss(rnd) {
  const u = Math.max(1e-12, rnd());
  return Math.sqrt(-2 * ln(u)) * Math.cos(2 * Math.PI * rnd());
}

// Moves time on: one step a minute since the last tick. sig: { [ticker]: z }, depth: the median balance
// now, kept only for stocks listed from now on (a listed stock's D never moves, or the same shares
// would sell for more as balances grow).
function tick(m, now, sig = {}, _unused = null, rnd = Math.random) {
  if (m.closed) return 0;
  const due = Math.floor((now - m.tick_ms) / TICK_MS);
  if (due <= 0) return 0;
  const steps = Math.min(due, CATCHUP);
  for (const st of live(m)) {
    st.sig = sigOffset(sig[st.t]);
    st.dem = demandOf(st, now);
    st.why = whyOf(st, sig[st.t], st.dem);
  }
  for (let i = 0; i < steps; i++) {
    // a long gap: the last step covers the minutes not replayed one by one
    const k = i === steps - 1 ? due - steps + 1 : 1;
    m.n += k;
    const at = m.tick_ms + k * TICK_MS;
    // the whole board: a crash or a rally (two draws every step, used or not, so the noise below keeps its pairs)
    const [c1, c2] = [rnd(), rnd()];
    if (c1 < 1 - (1 - CRASH_PER_DAY / 1440) ** k) {
      const up = c2 < 0.5;
      const size = CRASH_MIN + (CRASH_MAX - CRASH_MIN) * (up ? c2 / 0.5 : (c2 - 0.5) / 0.5);
      for (const st of live(m)) jump(st, ln(up ? 1 + size : 1 - size));
      m.events = [...(m.events || []), { ms: at, t: null, pct: up ? size : -size }].slice(-2000);
      const pc = Math.round(size * 100);
      m.news = [{ ms: at, t: null, up, text: up ? `ΡΑΛΙ στο Χρηματιστήριο του Αγίου Κάιν: όλο το ταμπλό +${pc}%.` : `ΚΡΑΧ στο Χρηματιστήριο του Αγίου Κάιν: όλο το ταμπλό -${pc}%.` }, ...m.news].slice(0, NEWS_KEEP);
    }
    for (const st of live(m)) {
      // one company's news: gaps the price at once and moves the fundamental with it for good
      const [e1, e2] = [rnd(), rnd()];
      if (e1 < 1 - (1 - EVENT_PER_DAY / 1440) ** k) {
        const up = e2 < 0.5;
        const u = up ? e2 / 0.5 : (e2 - 0.5) / 0.5;
        const size = EVENT_MIN + (EVENT_MAX - EVENT_MIN) * u;
        jump(st, ln(up ? 1 + size : 1 - size));
        m.events = [...(m.events || []), { ms: at, t: st.t, pct: up ? size : -size }].slice(-2000);
        const list = up ? EVENT_UP : EVENT_DOWN;
        const what = list[Math.floor(u * 997) % list.length];
        m.news = [{ ms: at, t: st.t, up, text: `${st.name} (${st.t}) ${up ? '+' : '-'}${Math.round(size * 100)}%: ${what}` }, ...m.news].slice(0, NEWS_KEEP);
      }
      st.shock *= SHOCK_DECAY ** k;
      const target = ln(START) + st.f + st.shock + st.sig + (st.dem || 0);
      const lp = ln(st.p);
      const pull = 1 - (1 - REVERT) ** k;
      setPrice(st, Math.exp(lp + pull * (target - lp) + NOISE * Math.sqrt(k) * gauss(rnd)));
      if (m.n % M_EVERY < k) st.m = [...st.m, st.p].slice(-M_KEEP);
      if (st.p <= BUST_P) bankrupt(m, st.t, m.tick_ms + k * TICK_MS);
    }
    m.tick_ms += k * TICK_MS;
    const hour = Math.floor(m.tick_ms / 3600e3) * 3600e3;
    for (const st of live(m)) if (!st.h.length || st.h[st.h.length - 1][0] < hour) st.h = [...st.h, [hour, st.p]].slice(-H_KEEP);
  }
  m.seq++;
  return due;
}
// News: the price gaps by d (ln) at once and the fundamental moves with it for good. A fading move would
// be a sure bet (buy the dip, wait for the bounce); a permanent one is a coin flip, fair in price.
function jump(st, d) {
  st.f += d;
  setPrice(st, st.p * Math.exp(d));
}
function setPrice(st, p) {
  st.p = p; // never clamped: the curve's maths must hold both ways (a buy past the ceiling is refused instead)
  if (st.p > st.hi) st.hi = st.p;
  if (st.p < st.lo) st.lo = st.p;
}

// Every trade fills at the board price, the ΑΑΔΕ's SPREAD off each way, and never moves it.
function quoteBuy(m, t, snow) {
  const st = m.stocks[t];
  const qty = (snow * (1 - SPREAD)) / st.p;
  return { qty, avg: snow / qty };
}
function quoteSell(m, t, qty) {
  const st = m.stocks[t];
  const snow = qty * st.p * (1 - SPREAD);
  return { snow, avg: st.p * (1 - SPREAD) };
}

// The bare trade on a holdings book ({ h, basis }): no checks, no balance.
function bookBuy(m, book, t, snow) {
  const q = quoteBuy(m, t, snow);
  aade(m, snow);
  m.stocks[t].vol += snow;
  book.h[t] = (book.h[t] || 0) + q.qty;
  book.basis[t] = (book.basis[t] || 0) + snow;
  return q;
}
function bookSell(m, book, t, qty) {
  const have = book.h[t] || 0;
  qty = Math.min(qty, have);
  const q = quoteSell(m, t, qty);
  aade(m, qty * m.stocks[t].p);
  m.stocks[t].vol += q.snow;
  const all = qty >= have * (1 - 1e-9);
  const basis = all ? book.basis[t] || 0 : ((book.basis[t] || 0) * qty) / have;
  if (all) { delete book.h[t]; delete book.basis[t]; } else { book.h[t] = have - qty; book.basis[t] -= basis; }
  return { ...q, qty, basis, net: q.snow - basis };
}

// A player's own buy with `snow` from their balance. Returns the error, or the fill.
function buy(m, c, name, t, snow, balance, now) {
  if (m.closed) return { error: 'Η αγορά έκλεισε: ο Άγιος Κάιν μοίρασε τα δώρα.' };
  const st = m.stocks[t];
  if (!st || st.delisted) return { error: 'Δεν υπάρχει τέτοια μετοχή.' };
  if (!(snow >= MIN_TRADE)) return { error: `Το ελάχιστο είναι ${MIN_TRADE} χιόνι.` };
  if (snow > balance) return { error: 'Δεν έχεις τόσο χιόνι.' };
  const p = pos(m, c);
  p.name = name;
  const q = bookBuy(m, p, t, snow);
  (st.flow ||= {})[c] = [now, 1];
  p.trades++;
  note(m, now, { name, kind: 'buy', t, snow });
  m.seq++;
  return { fill: { t, qty: q.qty, avg: q.avg, snow } };
}
// Sells `qty` shares (or all with qty = 'all'). net = what the sale moved total by.
function sell(m, c, name, t, qty, now) {
  if (m.closed) return { error: 'Η αγορά έκλεισε.' };
  const p = m.pos[c];
  const have = p?.h[t] || 0;
  if (!have) return { error: 'Δεν έχεις αυτή τη μετοχή.' };
  if (qty === 'all') qty = have;
  if (!(qty > 0)) return { error: 'Πόσες μετοχές;' };
  const r = bookSell(m, p, t, Math.min(qty, have));
  (m.stocks[t].flow ||= {})[c] = [now, -1];
  p.name = name;
  p.net += r.net;
  p.trades++;
  note(m, now, { name, kind: 'sell', t, snow: r.snow });
  m.seq++;
  return { fill: { t, qty: r.qty, avg: r.avg, snow: r.snow, basis: r.basis, net: r.net } };
}

// Follow accounts: the follower puts snow in, and every time the leader trades (or the
// follower joins) the account is rebalanced to the leader's own portfolio weights,
// through the market like any trade (the follower pays the ΑΑΔΕ both ways).
const valueOf = (m, h) => Object.entries(h).reduce((a, [t, q]) => a + q * (m.stocks[t]?.p || 0), 0);
function rebalance(m, acc, lead) {
  const leadH = Object.fromEntries(Object.entries(lead?.h || {}).filter(([t]) => m.stocks[t] && !m.stocks[t].delisted));
  const leadV = valueOf(m, leadH);
  const V = acc.cash + valueOf(m, acc.h);
  const want = (t) => (leadV > 0 ? (V * (leadH[t] || 0) * m.stocks[t].p) / leadV : 0);
  const MIN = Math.max(MIN_TRADE, V * 0.01); // skip dust: rebalancing costs spread
  for (const t of Object.keys(acc.h)) { // sells first, so the cash is there for the buys
    const over = acc.h[t] * m.stocks[t].p - want(t);
    if (over > MIN || (!want(t) && acc.h[t])) {
      const r = bookSell(m, acc, t, want(t) ? over / m.stocks[t].p : acc.h[t]);
      acc.cash += r.snow;
    }
  }
  for (const t of Object.keys(leadH)) {
    const under = Math.min(acc.cash, want(t) - (acc.h[t] || 0) * m.stocks[t].p);
    if (under > MIN) { bookBuy(m, acc, t, under); acc.cash -= under; }
  }
}
function followersOf(m, lead) {
  return Object.entries(m.pos).filter(([, p]) => p.follow && String(p.follow.lead) === String(lead));
}
// After a leader's own trade: every follower's account follows.
function mirror(m, lead) {
  for (const [, p] of followersOf(m, lead)) rebalance(m, p.follow, m.pos[lead]);
}

function follow(m, c, name, lead, leadName, snow, balance, now) {
  if (m.closed) return { error: 'Η αγορά έκλεισε.' };
  if (String(c) === String(lead)) return { error: 'Αυτό είναι το δικό σου χαρτοφυλάκιο.' };
  const L = m.pos[lead];
  if (!L || !L.name || !Object.keys(L.h).length) return { error: 'Δεν έχει μετοχές για να ακολουθήσεις.' };
  if (!(snow >= MIN_TRADE)) return { error: `Το ελάχιστο είναι ${MIN_TRADE} χιόνι.` };
  if (snow > balance) return { error: 'Δεν έχεις τόσο χιόνι.' };
  const p = pos(m, c);
  p.name = name;
  if (p.follow && String(p.follow.lead) !== String(lead)) return { error: 'Ακολουθείς ήδη ένα χαρτοφυλάκιο: κλείσε το πρώτα.' };
  if (!p.follow) p.follow = { lead: Number(lead), lead_name: leadName, cash: 0, h: {}, basis: {}, in: 0, since_ms: now };
  p.follow.cash += snow;
  p.follow.in += snow;
  rebalance(m, p.follow, L);
  note(m, now, { name, kind: 'follow', lead: leadName, snow });
  m.seq++;
  return { ok: true };
}
// Closes the account: everything sold, the cash back. net = what it moved total by.
function unfollow(m, c, now, why = 'unfollow') {
  const p = m.pos[c];
  const acc = p?.follow;
  if (!acc) return { error: 'Δεν ακολουθείς κανέναν.' };
  let snow = acc.cash;
  for (const t of Object.keys(acc.h)) snow += bookSell(m, acc, t, acc.h[t]).snow;
  const net = snow - acc.in;
  p.net += net;
  p.follow = null;
  if (why === 'unfollow') note(m, now, { name: p.name, kind: 'unfollow', lead: acc.lead_name, snow });
  m.seq++;
  return { snow, net, in: acc.in, lead: acc.lead };
}

// A player's own gift company. stake: snow invested at founding (the founder's first shares).
const BAD = /[\p{Extended_Pictographic}\p{Cc}\p{Co}]/u;
const clean = (v, max) => String(v ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
function companyInput(b) {
  const name = clean(b?.name, 28);
  const product = clean(b?.product, 40);
  const t = clean(b?.ticker, 5).toUpperCase();
  if (name.length < 2 || product.length < 2) return { error: 'Δώσε όνομα εταιρείας και προϊόν.' };
  if (!/^[A-Z]{3,5}$/.test(t)) return { error: 'Το σύμβολο: 3 έως 5 λατινικά κεφαλαία (π.χ. ELF).' };
  if (BAD.test(name) || BAD.test(product)) return { error: 'Χωρίς emoji και σύμβολα, μόνο γράμματα.' };
  return { name, product, t };
}
const foundMin = (balance) => Math.max(FOUND_MIN, Math.floor(balance * FOUND_SHARE));
function found(m, c, name, input, stake, balance, now) {
  if (m.closed) return { error: 'Η αγορά έκλεισε.' };
  const x = companyInput(input);
  if (x.error) return x;
  if (live(m).some((s) => s.founder === c)) return { error: 'Έχεις ήδη εταιρεία.' };
  if (CLAN_T.has(x.t) || m.stocks[x.t]) return { error: 'Αυτό το σύμβολο υπάρχει ήδη.' };
  if (live(m).some((s) => s.name.toLowerCase() === x.name.toLowerCase())) return { error: 'Υπάρχει ήδη εταιρεία με αυτό το όνομα.' };
  const fee = Math.floor(stake * FOUND_FEE);
  if (!(stake >= foundMin(balance))) return { error: `Το ελάχιστο κεφάλαιο είναι ${foundMin(balance)} χιόνι (1% του χιονιού σου).` };
  if (stake > balance) return { error: 'Δεν έχεις τόσο χιόνι.' };
  m.stocks[x.t] = stock({ t: x.t, kind: 'co', name: x.name, products: [x.product], founder: c, founder_name: name, founded_ms: now }, now);
  const p = pos(m, c);
  p.name = name;
  bookBuy(m, p, x.t, stake);
  note(m, now, { name, kind: 'found', t: x.t, co: x.name, snow: stake });
  m.news = [{ ms: now, t: x.t, up: true, text: `Νέα εισαγωγή: ${x.name} (${x.t}), ${x.product}, από ${name}.` }, ...m.news].slice(0, NEWS_KEEP);
  m.seq++;
  return { t: x.t, fee };
}

// Touchstones. `list` = the owner's Touchstones (names only, never leave the owner's view).
// Each wishes for one gift of a clan or city company, fixed by its name and the character.
function hash(s) { let h = 2166136261; for (const ch of String(s)) h = Math.imul(h ^ ch.codePointAt(0), 16777619); return h >>> 0; }
const CATALOG = [...Object.values(CLAN_CO).map((co) => [co.t, co]), ...Object.entries(GEN_CO)].flatMap(([t, co]) => co.products.map((product) => ({ t, product })));
function wishOf(charId, i, name, m) {
  const open = CATALOG.filter((x) => m.stocks[x.t] && !m.stocks[x.t].delisted);
  const pool = open.length ? open : CATALOG;
  return pool[hash(`${charId}|${i}|${name}`) % pool.length];
}
const giftCost = (perSec) => Math.max(GIFT_MIN, Math.floor(perSec * GIFT_HOURS * 3600));

// Buys gift `product` of company `t` for Touchstone i. Returns the error, or { cost, pct, wished }.
// Half the price is paid out to the company's shareholders (owed, balance only), the rest is gone.
function gift(m, c, name, i, t, product, wish, cost, balance, gifts, now) {
  if (m.closed) return { error: 'Ο Άγιος Κάιν έχει ήδη φύγει με το έλκηθρο.' };
  const st = m.stocks[t];
  if (!st || st.delisted || !st.products.includes(product)) return { error: 'Αυτό το δώρο δεν πουλιέται.' };
  if (gifts[i]) return { error: 'Έχεις ήδη πάρει δώρο σε αυτόν τον άνθρωπο.' };
  const fee = cost * SPREAD; // the ΑΑΔΕ's 5% on top of the price
  if (cost + fee > balance) return { error: 'Δεν έχεις αρκετό χιόνι για το δώρο (και το 5% της ΑΑΔΕ).' };
  m.aade = (m.aade || 0) + fee;
  const wished = wish && wish.t === t && wish.product === product;
  st.gifts++;
  st.sales += cost;
  st.f += GIFT_BUMP;
  payDividend(m, t, cost * DIV_SHARE);
  note(m, now, { name, kind: 'gift', t, product });
  m.seq++;
  return { cost: cost + fee, fee, wished, pct: wished ? WISH_PCT : GIFT_PCT };
}
// Shares of t held by everyone (own books and follow accounts), and the dividend owed to each.
function payDividend(m, t, amount) {
  const holders = [];
  for (const [c, p] of Object.entries(m.pos)) {
    const q = (p.h[t] || 0) + (p.follow?.h[t] || 0);
    if (q > 0) holders.push([c, q]);
  }
  const all = holders.reduce((a, [, q]) => a + q, 0);
  if (!all) return 0;
  const paid = Math.min(amount, DIV_CAP * all * m.stocks[t].p);
  const net = aade(m, paid);
  for (const [c, q] of holders) m.pos[c].owed += (net * q) / all;
  m.stocks[t].divs += paid;
  return paid;
}
// Takes what you are owed (dividends): balance only.
function claim(m, c) {
  const p = m.pos[c];
  const owed = Math.floor(p?.owed || 0);
  if (owed < 1) return 0;
  p.owed -= owed;
  m.seq++;
  return owed;
}

// The storytellers' headline: moves one stock (or all with t = null) by pct (-0.5..0.5).
function shock(m, t, pct, text, now) {
  const d = ln(1 + clip(pct, SHOCK_MAX));
  for (const st of live(m)) if (!t || st.t === t) st.shock += d;
  m.news = [{ ms: now, t: t || null, up: pct > 0, text: clean(text, 160) }, ...m.news].slice(0, NEWS_KEEP);
  m.seq++;
}

// What one share of t pays when everything is cashed out: the board price, less the ΑΑΔΕ.
function liquidate(m, t) {
  let Q = 0;
  for (const p of Object.values(m.pos)) Q += (p.h[t] || 0) + (p.follow?.h[t] || 0);
  const per = m.stocks[t].p * (1 - SPREAD);
  aade(m, Q * m.stocks[t].p);
  m.stocks[t].vol += Q * per;
  return per;
}
// Pays a book out at per-share prices (tickers not in `per` are kept). Returns { snow, basis, sold }.
function payBook(book, per) {
  let snow = 0; let basis = 0; const sold = [];
  for (const t of Object.keys(book.h)) {
    if (per[t] === undefined) continue;
    const v = book.h[t] * per[t];
    snow += v; basis += book.basis[t] || 0;
    sold.push({ t, qty: book.h[t], avg: per[t], snow: v, net: v - (book.basis[t] || 0) });
    delete book.h[t]; delete book.basis[t];
  }
  return { snow, basis, sold };
}
// ── Bonds, insurance, bankruptcy ──
const DAY = 864e5;
const bondRate = (st) => BOND_DAY + BOND_RISK_DAY * risk(st); // a day
const princ = (b) => b.principal ?? b.amt; // what was lent: the price less the ΑΑΔΕ's cut
const accrued = (b, now) => princ(b) * b.rate * Math.max(0, now - b.ms) / DAY;
// What a bond pays out now (at Christmas, early, or when its company is delisted): principal and interest, less the ΑΑΔΕ.
const bondOut = (m, b, now) => aade(m, princ(b) + accrued(b, now));
// Insurance premium for `cover` on st, until close_ms.
const premiumOf = (st, cover, now, close_ms) => cover * (INS_BASE + INS_RISK_DAY * risk(st) * Math.max(0, (close_ms || now) - now) / DAY);
// What you have in t that a bankruptcy would take: your shares at the board price and your bonds' principal.
const exposure = (m, p, t) => (p.h[t] || 0) * m.stocks[t].p + p.bonds.filter((b) => b.t === t).reduce((a, b) => a + princ(b), 0);

// Lends company t `amt` snow at today's rate (a day) until Christmas.
function bond(m, c, name, t, amt, balance, now) {
  if (m.closed) return { error: 'Η αγορά έκλεισε.' };
  const st = m.stocks[t];
  if (!st || st.delisted) return { error: 'Δεν υπάρχει τέτοια εταιρεία.' };
  if (!(amt >= MIN_TRADE)) return { error: `Το ελάχιστο είναι ${MIN_TRADE} χιόνι.` };
  if (amt > balance) return { error: 'Δεν έχεις τόσο χιόνι.' };
  const p = pos(m, c);
  if (p.bonds.length >= BOND_MAX) return { error: `Έχεις ήδη ${BOND_MAX} ομόλογα.` };
  p.name = name;
  const b = { id: ++m.bid, t, amt, principal: aade(m, amt), rate: bondRate(st), ms: now };
  p.bonds.push(b);
  st.vol += amt;
  note(m, now, { name, kind: 'bond', t, snow: amt });
  m.seq++;
  return { bond: b };
}
// Cashes a bond in before Christmas: principal and interest, the ΑΑΔΕ's SPREAD off all of it.
function redeem(m, c, id, now) {
  const p = m.pos[c];
  const i = p?.bonds?.findIndex((b) => b.id === Number(id)) ?? -1;
  if (i < 0) return { error: 'Δεν έχεις τέτοιο ομόλογο.' };
  if (m.closed) return { error: 'Η αγορά έκλεισε.' };
  const [b] = p.bonds.splice(i, 1);
  const interest = accrued(b, now);
  const snow = bondOut(m, b, now);
  p.net += snow - b.amt;
  m.seq++;
  return { t: b.t, amt: b.amt, interest, snow, net: snow - b.amt };
}
// Insures everything you have in t (shares and bonds, at today's value) against its bankruptcy until Christmas.
function insure(m, c, t, balance, now, close_ms) {
  if (m.closed) return { error: 'Η αγορά έκλεισε.' };
  const st = m.stocks[t];
  const p = m.pos[c];
  if (!st || st.delisted || !p) return { error: 'Δεν έχεις τίποτα σε αυτή την εταιρεία.' };
  pos(m, c);
  if (p.ins[t]) return { error: 'Έχεις ήδη ασφάλεια σε αυτή την εταιρεία.' };
  const cover = exposure(m, p, t);
  if (!(cover >= MIN_TRADE)) return { error: 'Δεν έχεις τίποτα σε αυτή την εταιρεία.' };
  const base = premiumOf(st, cover, now, close_ms);
  const premium = base * (1 + SPREAD); // and the ΑΑΔΕ's 5%
  if (premium > balance) return { error: 'Δεν έχεις αρκετό χιόνι για το ασφάλιστρο.' };
  m.aade = (m.aade || 0) + base * SPREAD;
  p.ins[t] = { cover, price: st.p, premium, ms: now };
  m.seq++;
  return { cover, premium };
}
// Πτώχευση: shares wiped, bonds pay RECOVERY, insurance pays its cover (up to what was lost). The
// players' side waits in their pending account. A clan or city company is relisted at START.
function bankrupt(m, t, now) {
  const st = m.stocks[t];
  if (!st || st.delisted) return false;
  const price = st.p;
  for (const p of Object.values(m.pos)) {
    p.bonds ||= []; p.ins ||= {}; p.pend ||= [];
    const q = p.h[t] || 0;
    if (q) { p.pend.push({ kind: 'bust', t, snow: 0, net: -(p.basis[t] || 0), qty: q, ms: now }); delete p.h[t]; delete p.basis[t]; }
    if (p.follow?.h[t]) { delete p.follow.h[t]; delete p.follow.basis[t]; }
    let lost = q ? q * (p.ins[t]?.price || price) : 0;
    for (const b of p.bonds.filter((x) => x.t === t)) {
      const back = aade(m, princ(b) * RECOVERY);
      p.pend.push({ kind: 'recovery', t, snow: back, net: back - b.amt, ms: now });
      lost += princ(b) - back;
    }
    p.bonds = p.bonds.filter((x) => x.t !== t);
    const ins = p.ins[t];
    if (ins) {
      const pay = Math.min(ins.cover, lost);
      if (pay > 0) { const got = aade(m, pay); p.pend.push({ kind: 'insured', t, snow: got, net: got, ms: now }); }
      delete p.ins[t];
    }
  }
  m.busts = [...(m.busts || []), { t, name: st.name, kind: st.kind, ms: now, price }].slice(-50);
  st.busts = (st.busts || 0) + 1;
  st.flow = {};
  const relist = st.kind !== 'co';
  if (relist) { st.f = 0; st.shock = 0; st.p = START; st.m = [...st.m, START].slice(-M_KEEP); } else st.delisted = true;
  const text = `ΠΤΩΧΕΥΣΗ: ${st.name} (${t}). Οι μέτοχοι τα έχασαν όλα, τα ομόλογα πληρώνουν ${Math.round(RECOVERY * 100)}%.${relist ? ' Επανεισαγωγή στις 100.' : ''}`;
  m.news = [{ ms: now, t, up: false, text }, ...m.news].slice(0, NEWS_KEEP);
  note(m, now, { name: st.name, kind: 'bust', t, co: st.name });
  m.seq++;
  return true;
}
// Takes what is waiting in your pending account (bankruptcies): balance and board total.
function settle(m, c) {
  const p = m.pos[c];
  if (!p?.pend?.length) return { snow: 0, net: 0, items: [] };
  const items = p.pend;
  p.pend = [];
  const snow = items.reduce((a, x) => a + x.snow, 0);
  const net = items.reduce((a, x) => a + x.net, 0);
  p.net += net;
  m.seq++;
  return { snow, net, items };
}

// Christmas: the market closes for good. Everyone is cashed out (payouts for routes/snow.js to pay).
function close(m, now) {
  if (m.closed) return [];
  m.closed = true;
  m.closed_ms = now;
  const per = {};
  for (const t of Object.keys(m.stocks)) if (!m.stocks[t].delisted) per[t] = liquidate(m, t);
  const out = [];
  for (const [c, p] of Object.entries(m.pos)) {
    const own = payBook(p, per);
    let balance = own.snow;
    let net = own.snow - own.basis;
    const sold = own.sold;
    if (p.follow) {
      const v = p.follow.cash + payBook(p.follow, per).snow;
      balance += v; net += v - p.follow.in;
      sold.push({ follow: p.follow.lead_name, snow: v, net: v - p.follow.in });
      p.follow = null;
    }
    for (const b of p.bonds || []) {
      const v = bondOut(m, b, now);
      balance += v; net += v - b.amt;
      sold.push({ bond: b.t, snow: v, net: v - b.amt });
    }
    for (const x of p.pend || []) { balance += x.snow; net += x.net; sold.push({ [x.kind]: x.t, snow: x.snow, net: x.net }); }
    p.bonds = []; p.pend = []; p.ins = {};
    balance += p.owed;
    p.owed = 0;
    p.net += net;
    if (balance > 0 || net) out.push({ c: Number(c), balance, net, sold });
  }
  m.news = [{ ms: now, t: null, up: true, text: 'Καμπανάκι λήξης: ο Άγιος Κάιν μοίρασε τα δώρα. Όλες οι θέσεις ρευστοποιήθηκαν.' }, ...m.news].slice(0, NEWS_KEEP);
  m.seq++;
  return out;
}
// The storytellers take a company off the board: holders paid at the board price, follow accounts get cash, bonds repaid.
function delist(m, t, now) {
  const st = m.stocks[t];
  if (!st || st.kind !== 'co' || st.delisted) return null;
  const per = { [t]: liquidate(m, t) };
  const out = [];
  for (const [c, p] of Object.entries(m.pos)) {
    const own = payBook(p, per);
    if (p.follow) p.follow.cash += payBook(p.follow, per).snow;
    if (own.snow > 0) { p.net += own.snow - own.basis; out.push({ c: Number(c), balance: own.snow, net: own.snow - own.basis }); }
    for (const b of (p.bonds || []).filter((x) => x.t === t)) {
      const v = bondOut(m, b, now);
      (p.pend ||= []).push({ kind: 'repaid', t, snow: v, net: v - b.amt, ms: now });
    }
    if (p.bonds) p.bonds = p.bonds.filter((x) => x.t !== t);
    if (p.ins) delete p.ins[t];
  }
  st.delisted = true;
  m.news = [{ ms: now, t, up: false, text: `Η ${st.name} (${t}) αποσύρθηκε από το ταμπλό.` }, ...m.news].slice(0, NEWS_KEEP);
  m.seq++;
  return out;
}
// Anything still in the market: holdings, follow accounts, bonds, pending payouts, unclaimed dividends.
const held = (m) => Object.values(m?.pos || {}).some((p) => Object.keys(p.h).length || p.follow || p.owed >= 1 || p.bonds?.length || p.pend?.length);

function note(m, now, x) {
  let espa = 0;
  m.feed = [{ ms: now, ...x }, ...m.feed].filter((f, i) => (f.name === ESPA && ++espa <= ESPA_KEEP) || i < FEED_KEEP);
}

// The market as player `me` sees it. Portfolios are public (that is how you pick whom to follow);
// owed dividends and the follow account's cash are only yours.
const refOf = (st, now) => {
  const back = st.m.length > M_KEEP - 1 ? st.m[0] : st.h.find(([ms]) => ms >= now - 864e5)?.[1] ?? st.open;
  return back || st.open;
};
function view(m, me, now, { balance = 0, open = true, close_ms = null } = {}) {
  const ref = (st) => refOf(st, now);
  const espa = Object.values(m.pos).find((p) => p.name === ESPA);
  const stocks = Object.values(m.stocks).filter((s) => !s.delisted).map((st) => {
    const holders = Object.values(m.pos).filter((p) => p.h[st.t] || p.follow?.h[st.t]).length;
    return {
      t: st.t, kind: st.kind, clan: st.clan || null, name: st.name, products: st.products,
      founder: st.founder ?? null, founder_name: st.founder_name || null, mine: st.founder === me,
      p: st.p, open: st.open, hi: st.hi, lo: st.lo, chg: st.p / ref(st) - 1, all: st.p / st.open - 1,
      m: st.m, h: st.h, why: st.why, gifts: st.gifts, holders, vol: st.vol,
      risk: risk(st), bond_rate: bondRate(st), ins_rate: premiumOf(st, 1, now, close_ms) * (1 + SPREAD), busts: st.busts || 0,
      espa: espa?.h[st.t] > 0, // the ΕΣΠΑ badge on the board
    };
  });
  const board = Object.entries(m.pos).map(([c, p]) => {
    const v = valueOf(m, p.h);
    const cost = Object.values(p.basis).reduce((a, x) => a + x, 0);
    return {
      id: Number(c), name: p.name, me: Number(c) === me, value: v, ret: cost > 0 ? v / cost - 1 : 0, net: p.net,
      top: Object.entries(p.h).map(([t, q]) => ({ t, v: q * (m.stocks[t]?.p || 0) })).sort((a, b) => b.v - a.v).slice(0, 3),
      followers: followersOf(m, c).length,
      following: p.follow ? p.follow.lead_name : null,
    };
  }).filter((b) => b.me || (b.name && (b.value > 0 || b.followers))).sort((a, b) => b.value - a.value); // unnamed = hidden: never listed
  const p = m.pos[me];
  const mine = p ? {
    h: Object.entries(p.h).map(([t, q]) => ({ t, q, v: q * m.stocks[t].p, basis: p.basis[t] || 0, sell: quoteSell(m, t, q).snow })),
    owed: Math.floor(p.owed), net: p.net, trades: p.trades,
    bonds: (p.bonds || []).map((b) => ({ ...b, principal: princ(b), interest: accrued(b, now), early: (princ(b) + accrued(b, now)) * (1 - SPREAD) })),
    ins: Object.entries(p.ins || {}).map(([t, x]) => ({ t, cover: x.cover, premium: x.premium })),
    pend: (p.pend || []).reduce((a, x) => ({ snow: a.snow + x.snow, net: a.net + x.net, n: a.n + 1 }), { snow: 0, net: 0, n: 0 }),
    follow: p.follow ? {
      lead: p.follow.lead, lead_name: p.follow.lead_name, in: p.follow.in, cash: p.follow.cash, since_ms: p.follow.since_ms,
      value: p.follow.cash + valueOf(m, p.follow.h),
      h: Object.entries(p.follow.h).map(([t, q]) => ({ t, v: q * m.stocks[t].p })),
    } : null,
  } : { h: [], owed: 0, net: 0, trades: 0, follow: null, bonds: [], ins: [], pend: { snow: 0, net: 0, n: 0 } };
  return {
    now, open, closed: m.closed, close_ms, closed_ms: m.closed_ms || null, balance,
    spread: SPREAD, min_trade: MIN_TRADE, bust_p: BUST_P, recovery: RECOVERY,
    found_min: foundMin(balance), found_fee: FOUND_FEE, has_company: live(m).some((s) => s.founder === me),
    busts: (m.busts || []).slice(-10).reverse(),
    stocks, board, mine, news: m.news, feed: m.feed.filter((f) => f.name).map(({ ms, name, kind, t, product, lead, co, snow }) => ({ ms, name, kind, t, product, lead, co, snow })),
  };
}

// Lines for the snow game's news bar (routes/snow.js /api/snow/feed): companies, never players.
const pctTxt = (x) => `${x >= 0 ? '+' : ''}${Math.round(x * 100)}%`;
function headlines(m, now) {
  if (!m || m.closed) return [];
  const out = [];
  const st = live(m).map((x) => ({ x, chg: x.p / refOf(x, now) - 1 }));
  const up = [...st].sort((a, b) => b.chg - a.chg)[0];
  const down = [...st].sort((a, b) => a.chg - b.chg)[0];
  const fresh = m.news.filter((n) => now - n.ms < 6 * 3600e3);
  const board = fresh.find((n) => !n.t); // a crash or a rally: the biggest story there is
  if (board) out.push(board.text);
  for (const b of (m.busts || []).filter((x) => now - x.ms < DAY)) out.push(`ΠΤΩΧΕΥΣΗ στο Χρηματιστήριο του Αγίου Κάιν: ${b.name}. Οι μέτοχοι έμειναν με άδεια χέρια.`);
  if (up && up.chg >= 0.03) out.push(`Χρηματιστήριο: ${up.x.name} ${pctTxt(up.chg)} σήμερα. Τι ξέρουν οι αγοραστές;`);
  if (down && down.chg <= -0.03) out.push(`Βουτιά στο ταμπλό: ${down.x.name} ${pctTxt(down.chg)} σήμερα.`);
  const shaky = st.filter((s) => risk(s.x) > 0.5).sort((a, b) => a.x.p - b.x.p)[0];
  if (shaky) out.push(`Φήμες για πτώχευση: ${shaky.x.name} στις ${shaky.x.p.toFixed(2)}. Τα ομόλογά της δίνουν ${(bondRate(shaky.x) * 100).toFixed(1)}% τη μέρα.`);
  const news = fresh.find((n) => n.t && !/^ΠΤΩΧΕΥΣΗ/.test(n.text));
  if (news) out.push(`Χρηματιστήριο: ${news.text}`);
  return out.slice(0, 3);
}

module.exports = {
  START, TICK_MS, SPREAD, EVENT_PER_DAY, CRASH_PER_DAY, DEMAND_MAX, DEMAND_MS, BUST_P, RECOVERY, BOND_DAY, BOND_RISK_DAY, INS_BASE, INS_RISK_DAY, GIFT_HOURS, GIFT_MIN, GIFT_PCT, WISH_PCT, MAX_TOUCH, FOUND_FEE, FOUND_MIN, MIN_TRADE, DIV_SHARE, DIV_CAP, GIFT_BUMP,
  CLAN_CO, GEN_CO, CATALOG, newMarket, addClans, tick, quoteBuy, quoteSell, held, risk, bondRate, premiumOf, bond, redeem, insure, bankrupt, settle, headlines, buy, sell, follow, unfollow, mirror, rebalance,
  companyInput, found, foundMin, wishOf, giftCost, gift, claim, shock, close, delist, view, valueOf,
};
