// back/services/snowPaper.js
//
// Σοφοκλέους Street Journal (user 12-21): the snow stock market's newspaper. Every Athens
// midnight while the market is open, the Discord bot posts the day's front page to the news
// channel as one PNG (jobs/index.js 'snow-paper'), and a final edition when the market closes
// at Christmas. Admin > Snow can preview it and send it by hand.
//
// build(): pure, market JSON + the day's trades in, page model out (tests/snowPaper.test.js).
// words(): the Greek copy from templates; Gemini may rewrite the headline, story and tipster
// column (aiWords), never the numbers. render(): SVG -> PNG with sharp. Every glyph is a path
// from the bundled fonts (assets/fonts, OFL), so the host's fonts never matter.
//
// Players appear by character name only, the way the market's own board shows them: a position
// without a name (hidden characters, practice saves) never reaches the page. Touchstones never.
const path = require('path');
const TextToSVG = require('text-to-svg');
const mkt = require('./snowMarket');
const { big } = require('./snowStats');
const { art, PHOTOS } = require('./snowPaperArt');

const TZ = 'Europe/Athens';
const ESPA = 'ΕΣΠΑ'; // the name routes/snow.js gives the admin's market seat
const ESPA_IN = [
  'εγκρίθηκε χρηματοδότηση ΕΣΠΑ μέσα σε μία νύχτα, ρεκόρ για τα ελληνικά δεδομένα.',
  'το Δημόσιο έδωσε ΕΣΠΑ για «ψηφιακό μετασχηματισμό». Η διοίκηση αγόρασε ήδη καινούργιο τζιπ.',
  'εντάσσεται στο ΕΣΠΑ. Η εταιρεία ευχαριστεί «τους ανθρώπους της» στο υπουργείο.',
  'πράσινο φως για ΕΣΠΑ. Οι ανταγωνιστές ζήτησαν να δουν τον φάκελο, ο φάκελος χάθηκε.',
  'χρηματοδότηση ΕΣΠΑ για «καινοτομία και εξωστρέφεια». Κανείς δεν ξέρει τι σημαίνει, όλοι συμφωνούν.',
];
const ESPA_OUT = [
  'το Δημόσιο ζητά πίσω τα λεφτά του ΕΣΠΑ. Η εταιρεία ζητά «λίγο χρόνο ακόμα».',
  'τέλος η χρηματοδότηση ΕΣΠΑ μετά από έλεγχο. Οι ελεγκτές βρήκαν μόνο ένα τζιπ.',
  'το ΕΣΠΑ αποχώρησε. Το επενδυτικό σχέδιο θα συνεχιστεί «με ίδια κεφάλαια», δηλαδή καθόλου.',
];
const DAY = 864e5;
const HOUR = 3600e3;
const NAME = 'Σοφοκλέους Street Journal';

// ---------- time ----------
function athensParts(ms) {
  const f = new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
  return Object.fromEntries(f.formatToParts(ms).filter((p) => p.type !== 'literal').map((p) => [p.type, Number(p.value)]));
}
// The Athens midnight that starts the day `ms` is in (Athens changes clocks at 03:00/04:00, never at midnight).
function dayStart(ms) {
  const p = athensParts(ms);
  const offset = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second) - Math.floor(ms / 1000) * 1000;
  return Date.UTC(p.year, p.month - 1, p.day) - offset;
}
const dateKey = (ms) => { const p = athensParts(ms); return `${p.year}-${String(p.month).padStart(2, '0')}-${String(p.day).padStart(2, '0')}`; };
const elDate = (ms, o) => new Intl.DateTimeFormat('el-GR', { timeZone: TZ, ...o }).format(ms);
const UP = (s) => s.toLocaleUpperCase('el-GR'); // Greek capitals drop their accents

// ---------- numbers ----------
const num = (x, d = 2) => Number(x).toLocaleString('el-GR', { minimumFractionDigits: d, maximumFractionDigits: d });
const pct = (x) => `${x >= 0 ? '+' : '–'}${num(Math.abs(x) * 100, 1)}%`;
const snow = (x) => `${x < 0 ? '–' : ''}${big(Math.abs(x))}`;

// A stock's price at `ms`: the last hourly point at or before it (the board price once the market has ticked past it).
function priceAt(m, st, ms) {
  if (ms >= m.tick_ms) return st.p;
  let p = null;
  for (const [t, v] of st.h) { if (t > ms) break; p = v; }
  return p;
}

// A seeded random (the preview and the post of one day pick the same tips and art).
function seeded(key) {
  let a = 2166136261;
  for (const ch of String(key)) a = Math.imul(a ^ ch.codePointAt(0), 16777619);
  return () => { a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}

// ---------- the page model ----------
// cut: the edition's closing time (the Athens midnight that ends the day, or now for a preview).
// trades: snow_market_trades rows in the window ({ character_id, kind, ticker, net, at }).
// prev: the snapshot saved with the last edition ({ aade }), for the ΑΑΔΕ's take of the day.
function build(m, { cut, trades = [], prev = null, final = false }) {
  const from = final ? m.created_ms : Math.max(m.created_ms, dayStart(cut - 1));
  const to = final ? (m.closed_ms || cut) : cut;
  const live = Object.values(m.stocks).filter((s) => !s.delisted || m.busts?.some((b) => b.t === s.t && b.ms >= from && b.ms <= to));
  const busts = (m.busts || []).filter((b) => b.ms >= from && b.ms <= to);
  const bustT = new Set(busts.map((b) => b.t));
  const rows = live.map((st) => {
    const open = priceAt(m, st, from) ?? st.h[0]?.[1] ?? mkt.START;
    const close = st.delisted ? (busts.find((b) => b.t === st.t)?.price ?? st.p) : (priceAt(m, st, to) ?? st.p);
    return { t: st.t, name: st.name, kind: st.kind, open, p: close, chg: close / open - 1, bust: bustT.has(st.t), delisted: !!st.delisted, risk: mkt.risk(st), st };
  });
  const listed = rows.filter((r) => !r.delisted);
  // a company that went bust today was relisted at 100: its day isn't a gain
  const movers = rows.filter((r) => !r.bust).sort((a, b) => b.chg - a.chg);
  const spark = (st) => {
    const pts = [];
    for (let t = from; t < to; t += Math.max(HOUR, (to - from) / 48)) { const v = priceAt(m, st, t); if (v != null) pts.push(v); }
    pts.push(priceAt(m, st, to) ?? st.p);
    return pts;
  };
  const line = (r) => ({ t: r.t, name: r.name, p: r.p, chg: r.chg, spark: spark(r.st) });

  // Γενικός Δείκτης: the clans' and the city's companies (all listed at 100), mean price x10.
  const core = Object.values(m.stocks).filter((s) => s.kind !== 'co');
  const indexAt = (t) => {
    const v = core.map((s) => (s.h[0]?.[0] <= t ? priceAt(m, s, t) : null)).filter((x) => x != null);
    return v.length ? (v.reduce((a, x) => a + x, 0) / v.length) * 10 : 1000;
  };
  const series = [];
  const stepI = Math.max(HOUR, (to - from) / 96);
  for (let t = from; t < to; t += stepI) series.push([t, indexAt(t)]);
  series.push([to, indexAt(to)]);

  // the day's stories: crashes/rallies and company headlines, with their reasons from the news
  const events = (m.events || []).filter((e) => e.ms >= from && e.ms <= to).map((e) => {
    const st = e.t ? m.stocks[e.t] : null;
    const n = (m.news || []).find((x) => x.ms === e.ms && x.t === e.t);
    const why = n?.text?.split(': ').slice(1).join(': ') || null;
    return { ms: e.ms, t: e.t, name: st?.name || null, pct: e.pct, why };
  });
  const board = events.filter((e) => !e.t).sort((a, b) => Math.abs(b.pct) - Math.abs(a.pct))[0] || null;
  const listings = (m.news || []).filter((n) => n.ms >= from && n.ms <= to && /^Νέα εισαγωγή/.test(n.text)).map((n) => n.text);

  // players: character names only, the way the market's own board lists them
  // ΕΣΠΑ (the admin, a bottomless purse) is never ranked among the players: it gets its own item instead
  const named = (c) => (m.pos[c]?.name && m.pos[c].name !== ESPA ? m.pos[c].name : null);
  const espaRows = trades.filter((r) => m.pos[r.character_id]?.name === ESPA);
  const cos = (kinds) => [...new Set(espaRows.filter((r) => kinds.includes(r.kind) && m.stocks[r.ticker]).map((r) => r.ticker))]
    .map((t) => ({ t, name: m.stocks[t].name }));
  const espa = espaRows.length ? { n: espaRows.length, buy: cos(['buy', 'found', 'bond']), sell: cos(['sell', 'redeem']) } : null;
  const at = (t) => (!m.stocks[t] ? 0 : to >= m.tick_ms ? m.stocks[t].p : priceAt(m, m.stocks[t], to)) || 0;
  const rich = Object.entries(m.pos).filter(([c]) => named(c))
    .map(([, p]) => ({ name: p.name, value: Object.entries(p.h).reduce((a, [t, q]) => a + q * at(t), 0), net: p.net || 0 }));
  const byValue = rich.filter((r) => r.value > 0).sort((a, b) => b.value - a.value).slice(0, 5);
  const byNet = [...rich].filter((r) => r.net).sort((a, b) => b.net - a.net);
  const fans = {};
  for (const p of Object.values(m.pos)) if (p.follow?.lead != null) fans[p.follow.lead] = (fans[p.follow.lead] || 0) + 1;
  const [leadC, leadN] = Object.entries(fans).filter(([c]) => named(c)).sort((a, b) => b[1] - a[1])[0] || [];
  const done = trades.filter((r) => named(r.character_id) && ['sell', 'close', 'unfollow', 'redeem'].includes(r.kind) && r.net);
  const best = [...done].sort((a, b) => b.net - a.net)[0];
  const worst = [...done].sort((a, b) => a.net - b.net)[0];
  const count = {};
  for (const r of trades) if (named(r.character_id)) count[r.character_id] = (count[r.character_id] || 0) + 1;
  const [busyC, busyN] = Object.entries(count).sort((a, b) => b[1] - a[1])[0] || [];
  const trade = (r) => r && { name: named(r.character_id), net: r.net, t: r.ticker, co: m.stocks[r.ticker]?.name || null };

  const issue = Math.max(1, Math.round((dayStart(to - 1) - dayStart(m.created_ms)) / DAY) + 1);
  const aadeTotal = m.aade || 0;
  return {
    final, from, to, issue, key: final ? `${dateKey(to)}-final` : dateKey(to - 1),
    printed: final ? to : to + 1, // the midnight edition is dated the morning it is read
    index: { open: series[0][1], close: series[series.length - 1][1], series },
    gainers: movers.filter((r) => r.chg > 0).slice(0, 3).map(line),
    losers: movers.filter((r) => r.chg < 0).reverse().slice(0, 3).map(line),
    espa,
    board: listed.sort((a, b) => a.t.localeCompare(b.t)).map((r) => ({ t: r.t, name: r.name, p: r.p, chg: r.chg, kind: r.kind })),
    busts: busts.map((b) => ({ t: b.t, name: b.name, price: b.price, relisted: b.kind !== 'co' })),
    risky: listed.filter((r) => r.risk > 0).sort((a, b) => b.risk - a.risk).slice(0, 3).map((r) => ({ t: r.t, name: r.name, p: r.p, rate: mkt.bondRate(r.st) })),
    events, board_event: board, listings,
    rich: byValue, winners: byNet.filter((r) => r.net > 0).slice(0, 5), loser: byNet.filter((r) => r.net < 0).at(-1) || null,
    followed: leadC ? { name: named(leadC), n: leadN } : null,
    best: best && best.net > 0 ? trade(best) : null, worst: worst && worst.net < 0 ? trade(worst) : null,
    busy: busyC ? { name: named(busyC), n: busyN } : null,
    aade: { day: prev?.aade != null ? Math.max(0, aadeTotal - prev.aade) : null, total: aadeTotal },
    listed: listed.length,
    snapshot: { aade: aadeTotal, key: final ? 'final' : dateKey(to - 1) },
  };
}

// ---------- the words ----------
const TIP_WHY = [
  'Το είδε στον ύπνο του, και ο ύπνος του δεν έχει πέσει ποτέ έξω. Σχεδόν ποτέ.',
  'Του το ψιθύρισε ο ταξιτζής στη Συγγρού. Ο ταξιτζής ήταν πολύ σίγουρος.',
  'Το λέει το φλιτζάνι του καφέ, και το φλιτζάνι δεν είχε κατακάθι από χθες.',
  'Η γιαγιά του λέει ότι έτσι έκανε και το \'87.',
  'Στο Κολωνάκι δεν μιλάνε για τίποτε άλλο. Κυρίως επειδή κάνει κρύο.',
  'Ο Κρόνος βρίσκεται σε τέτοια θέση που κάτι θα γίνει. Δεν ξέρουμε τι.',
  'Ένας ταμίας από το Mike\'s Casino του έκλεισε το μάτι. Ή είχε τικ.',
  'Το διάβασε σε τοίχο στα Εξάρχεια, δίπλα σε μια πολύ ωραία ζωγραφιά.',
  'Ρώτησε έναν Malkavian. Ο Malkavian απάντησε «ναι» πριν ολοκληρώσει την ερώτηση.',
  'Η αγορά «θέλει» να ανέβει. Έτσι λέμε όταν δεν ξέρουμε.',
];
const QUIET = ['Μια νύχτα χωρίς ιστορία στη Σοφοκλέους', 'Ήσυχα στο ταμπλό, νευρικά στα καφενεία', 'Οι μετοχές κοιμήθηκαν, οι επενδυτές όχι'];

function words(pg) {
  const rnd = seeded(pg.key);
  const pick = (a) => a[Math.floor(rnd() * a.length)];
  const top = pg.gainers[0];
  const bottom = pg.losers[0];
  const ev = pg.board_event;
  let pic;
  let title;
  let deck;
  if (pg.final) {
    pic = 'final';
    title = 'Χτύπησε η καμπάνα: ο Άγιος Κάιν έκλεισε το Χρηματιστήριο';
    deck = `Όλες οι θέσεις ρευστοποιήθηκαν. Ο Γενικός Δείκτης τελείωσε στις ${num(pg.index.close)} μονάδες, ${pct(pg.index.close / 1000 - 1)} από την πρώτη μέρα.`;
  } else if (pg.busts.length) {
    pic = 'bust';
    title = pg.busts.length > 1 ? `Μαύρη μέρα: ${pg.busts.length} πτωχεύσεις στη Σοφοκλέους` : `Πτώχευση: ${pg.busts[0].name}`;
    deck = `Οι μέτοχοι έμειναν με άδεια χέρια, τα ομόλογα πληρώνουν ${Math.round(mkt.RECOVERY * 100)}%. Ο Γενικός Δείκτης ${pct(pg.index.close / pg.index.open - 1)}.`;
  } else if (ev && ev.pct < 0) {
    pic = 'crash';
    title = `ΚΡΑΧ! Όλο το ταμπλό ${pct(ev.pct)} μέσα σε ένα λεπτό`;
    deck = `Πανικός στη Σοφοκλέους. Ο Γενικός Δείκτης έκλεισε στις ${num(pg.index.close)} μονάδες (${pct(pg.index.close / pg.index.open - 1)}).`;
  } else if (ev) {
    pic = 'rally';
    title = `Ράλι! Όλο το ταμπλό ${pct(ev.pct)} μέσα σε ένα λεπτό`;
    deck = `Σαμπάνιες στη Σοφοκλέους. Ο Γενικός Δείκτης έκλεισε στις ${num(pg.index.close)} μονάδες (${pct(pg.index.close / pg.index.open - 1)}).`;
  } else if (Math.abs(pg.index.close / pg.index.open - 1) >= 0.03) { // the market's mood picks the picture
    const ich = pg.index.close / pg.index.open - 1;
    const star = ich < 0 ? top : bottom;
    pic = ich < 0 ? 'crash' : 'rally';
    title = `${ich < 0 ? 'Πτώση' : 'Άνοδος'} ${pct(ich)} για τον Γενικό Δείκτη`;
    deck = `Ο Γενικός Δείκτης έκλεισε στις ${num(pg.index.close)} μονάδες.${star ? ` Κόντρα στο ρεύμα: ${star.name} ${pct(star.chg)}.` : ''}`;
  } else if (top && top.chg >= 0.1) {
    pic = 'rally';
    title = `${top.name} ${pct(top.chg)}: τι ξέρουν οι αγοραστές;`;
    deck = `Η μετοχή της ημέρας έκλεισε στις ${num(top.p)}.${bottom ? ` Στον πάτο: ${bottom.name} (${pct(bottom.chg)}).` : ''}`;
  } else if (bottom && bottom.chg <= -0.1) {
    pic = 'crash';
    title = `Βουτιά: ${bottom.name} ${pct(bottom.chg)}`;
    deck = `Η χειρότερη μετοχή της ημέρας έκλεισε στις ${num(bottom.p)}. Ο Γενικός Δείκτης ${pct(pg.index.close / pg.index.open - 1)}.`;
  } else {
    pic = pg.index.close < pg.index.open ? 'crash' : 'rally'; // a calm night: the cartoon just follows the index
    const fund = pg.espa?.buy || [];
    title = fund.length ? `Βρέχει ΕΣΠΑ: χρηματοδότηση για ${fund[0].name}${fund.length > 1 ? ` και ${fund.length - 1} ακόμα` : ''}` : pick(QUIET);
    deck = `Ο Γενικός Δείκτης έκλεισε στις ${num(pg.index.close)} μονάδες (${pct(pg.index.close / pg.index.open - 1)}).`;
  }
  const story = [];
  for (const e of pg.events.filter((x) => x.t).sort((a, b) => Math.abs(b.pct) - Math.abs(a.pct)).slice(0, 6)) {
    story.push(`${e.name} (${e.t}) ${pct(e.pct)}${e.why ? `: ${e.why}` : '.'}`);
  }
  // ΕΣΠΑ's trades, told as the state handing out (or taking back) development money
  for (const c of (pg.espa?.buy || []).slice(0, 3)) story.push(`${c.name} (${c.t}): ${pick(ESPA_IN)}`);
  for (const c of (pg.espa?.sell || []).slice(0, 2)) story.push(`${c.name} (${c.t}): ${pick(ESPA_OUT)}`);
  for (const b of pg.busts) story.push(`${b.name} (${b.t}): έπεσε στις ${num(b.price)} και κήρυξε πτώχευση.${b.relisted ? ' Επανεισάγεται στις 100.' : ' Αποσύρθηκε από το ταμπλό.'}`);
  for (const l of pg.listings.slice(0, 3)) story.push(l);
  if (!story.length) story.push('Καμία μεγάλη είδηση. Οι τιμές κινήθηκαν με τα δικά τους μυστικά: το χιόνι που καθαρίστηκε, τα κάλαντα, τα κυνήγια της νύχτας.');
  // the tipster picks at random: the joke is that he is wrong as often as he is right
  const pool = pg.board.filter((r) => !pg.busts.some((b) => b.t === r.t));
  const tips = [];
  for (const call of ['ΑΓΟΡΑ', 'ΑΓΟΡΑ', 'ΠΩΛΗΣΗ']) {
    const left = pool.filter((r) => !tips.some((x) => x.t === r.t));
    if (!left.length) break;
    const r = left[Math.floor(rnd() * left.length)];
    tips.push({ t: r.t, name: r.name, call, why: TIP_WHY[Math.floor(rnd() * TIP_WHY.length)] });
  }
  const caption = {
    final: 'Ο Άγιος Κάιν μοιράζει τα δώρα. Η ΑΑΔΕ μοιράζει τα υπόλοιπα.',
    bust: 'Οι μέτοχοι έξω από τα γραφεία της εταιρείας, χθες βράδυ.',
    crash: 'Χρηματιστής κατεβαίνει από τον όροφο με τον γρήγορο τρόπο.',
    rally: 'Πανηγυρισμοί στο ταμπλό. Η ΑΑΔΕ πανηγυρίζει διακριτικά.',
  }[pic];
  // the second picture, an archive photo of the Haven's people: one per paper, the fourth for Christmas
  const photo = pg.final ? 'xmas' : PHOTOS[(pg.issue - 1) % (PHOTOS.length - 1)];
  const photo_caption = {
    floor: 'Η αίθουσα συναλλαγών της Σοφοκλέους, χθες τα μεσάνυχτα. Κανείς δεν κοιτάει τον πίνακα.',
    kiosk: 'Ουρά στο περίπτερο για το χθεσινό φύλλο. Το σημερινό το διαβάζετε τώρα.',
    vault: 'Από το θησαυροφυλάκιο: κάποιοι μετράνε κέρδη, κάποιοι μετράνε τους άλλους.',
    xmas: 'Σύνταγμα, παραμονή: ο Άγιος Κάιν μοιράζει δώρα και η ουρά φτάνει ως τη Σοφοκλέους.',
  }[photo];
  return { pic, photo, photo_caption, title, deck, story, tips, caption, tip_note: 'Ο κ. Σίγουρος δεν έχει πετύχει ποτέ πρόβλεψη. Γι\' αυτό λέμε ότι του πέφτει η σειρά.' };
}

// Gemini rewrites the headline, deck, story, caption and the tipster's reasons in a tabloid
// financial voice. It gets the facts the page prints and nothing else (no risk numbers, so its
// tips stay as blind as the code's), and only the prose comes back: numbers, picks and the
// picture stay ours. Any failure keeps the template words; the paper goes out either way.
async function aiWords(pg, wd, gen = require('./ruleMasterService').callGeminiGenerate) {
  const facts = {
    edition: pg.final ? 'final edition: the market closed for Christmas, everything cashed out' : 'daily edition, the night session that just ended',
    index: { close: num(pg.index.close), change: pct(pg.index.close / pg.index.open - 1) },
    crash_or_rally: pg.board_event ? pct(pg.board_event.pct) : null,
    gainers: pg.gainers.map((g) => `${g.name} (${g.t}) ${pct(g.chg)}`),
    losers: pg.losers.map((g) => `${g.name} (${g.t}) ${pct(g.chg)}`),
    bankruptcies: pg.busts.map((b) => `${b.name} (${b.t}) at ${num(b.price)}`),
    headlines: pg.events.filter((e) => e.t).map((e) => `${e.name} ${pct(e.pct)}${e.why ? `: ${e.why}` : ''}`).slice(0, 8),
    new_listings: pg.listings.slice(0, 3),
    richest: pg.rich.slice(0, 3).map((r) => r.name),
    espa: pg.espa ? { funded: pg.espa.buy.map((c) => `${c.name} (${c.t})`), withdrawn: pg.espa.sell.map((c) => `${c.name} (${c.t})`) } : null,
    best_trade: pg.best?.name || null,
    worst_trade: pg.worst?.name || null,
    picture: wd.pic,
    tips: wd.tips.map((t) => `${t.call} ${t.name} (${t.t})`),
  };
  const system = 'Γράφεις την πρώτη σελίδα της «Σοφοκλέους Street Journal», σατιρικής οικονομικής εφημερίδας για το Χριστουγεννιάτικο '
    + 'χρηματιστήριο ενός παιχνιδιού χιονιού σε ένα LARP βαμπίρ στην Αθήνα (Athens Through Time). Οι εταιρείες είναι εταιρείες δώρων των '
    + 'φυλών (clans) και της πόλης, ο «Άγιος Κάιν» φέρνει τα δώρα, η ΑΑΔΕ παίρνει 5% από κάθε συναλλαγή. Ύφος: πειραχτικό ελληνικό '
    + 'οικονομικό ταμπλόιντ, σύντομο, με χιούμορ, χωρίς χυδαιότητες. Γράφεις ΜΟΝΟ στα ελληνικά (ονόματα εταιρειών και παικτών όπως δίνονται). '
    + 'Μην αλλάζεις κανέναν αριθμό, μην εφευρίσκεις αριθμούς ή γεγονότα, μη χρησιμοποιείς emoji. Μένεις μέσα στον κόσμο της εφημερίδας: '
    + 'μην αναφέρεις το LARP, το παιχνίδι ή την ίδια την εφημερίδα. Κανονική ελληνική ορθογραφία: κεφαλαίο μόνο το πρώτο γράμμα '
    + 'της πρότασης και τα κύρια ονόματα, ποτέ όλο με κεφαλαία ή όλο με πεζά. Ο «κ. Σίγουρος» είναι ο αναλυτής '
    + 'της εφημερίδας που δεν πετυχαίνει ποτέ: γράψε για κάθε σύσταση του μια αστεία, ψεύτικη αιτιολογία (μία πρόταση). '
    + 'Αν υπάρχει "espa", γράψε το ως ειδήσεις: το Δημόσιο έδωσε χρηματοδότηση ΕΣΠΑ στις εταιρείες του "funded" και την πήρε πίσω από όσες είναι στο "withdrawn", με σάτιρα για τη γραφειοκρατία και τα «ημέτερα».';
  const prompt = `Τα γεγονότα (JSON):\n${JSON.stringify(facts)}\n\nΑπάντησε μόνο με JSON: {"title": πρωτοσέλιδος τίτλος για τη μεγαλύτερη `
    + 'είδηση της νύχτας, που συμφωνεί με τους αριθμούς (άνοδος ή πτώση), έως 70 χαρακτήρες, "deck": υπότιτλος έως 160 χαρακτήρες, '
    + '"caption": αστεία λεζάντα κάτω από την εικόνα, έως 90 χαρακτήρες, σαν λεζάντα φωτογραφίας εφημερίδας, χωρίς να την περιγράφει κατά λέξη (η εικόνα: '
    + `${{ crash: 'σκίτσο, βαμπίρ χρηματιστής κρέμεται από βέλος που πέφτει', rally: 'σκίτσο, βαμπίρ χρηματιστής σερφάρει σε βέλος που ανεβαίνει με σαμπάνια', bust: 'σκίτσο, κηδεία με φέρετρο-κουτί δώρου', final: 'σκίτσο, ο Άγιος Κάιν με έλκηθρο και νυχτερίδες πάνω από την Ακρόπολη' }[wd.pic]}), `
    + '"story": πίνακας 3 έως 6 σύντομων παραγράφων (έως 220 χαρακτήρες η καθεμία) με τα γεγονότα της νύχτας, '
    + `"tips": πίνακας ${wd.tips.length} αιτιολογιών (έως 120 χαρακτήρες), μία για κάθε σύσταση με τη σειρά}`;
  try {
    const { text } = await gen(prompt, system, [], 1400, 30000, { temperature: 0.9, source: 'snow-paper', json: true });
    const j = JSON.parse(String(text).replace(/^```(?:json)?\s*|\s*```$/g, ''));
    const reg = fonts().reg.font;
    const ok = (s, max) => {
      if (typeof s !== 'string') return null;
      let clean = [...s].filter((ch) => !ch.trim() || reg.charToGlyph(ch).index !== 0).join('').replace(/\s+/g, ' ').trim();
      if (!clean || /by\s+night/i.test(clean)) return null; // the LARP's name rule
      if (clean.length > max) { // too long: end at the last full sentence, else the last word
        const cut = clean.slice(0, max);
        const dot = Math.max(cut.lastIndexOf('. '), cut.lastIndexOf('! '), cut.lastIndexOf('; '));
        clean = dot > max / 2 ? cut.slice(0, dot + 1) : `${cut.slice(0, cut.lastIndexOf(' '))}…`;
      }
      return clean;
    };
    const story = Array.isArray(j.story) ? j.story.map((x) => ok(x, 300)).filter(Boolean).slice(0, 6) : [];
    return {
      ...wd,
      title: ok(j.title, 90) || wd.title,
      deck: ok(j.deck, 200) || wd.deck,
      caption: ok(j.caption, 110) || wd.caption,
      story: story.length >= 2 ? story : wd.story,
      tips: wd.tips.map((t, i) => ({ ...t, why: ok(j.tips?.[i], 150) || t.why })),
      ai: true,
    };
  } catch {
    return wd;
  }
}

// ---------- drawing ----------
const FONT_DIR = path.join(__dirname, '..', 'assets', 'fonts');
let F = null;
function fonts() {
  if (!F) {
    const load = (f) => TextToSVG.loadSync(path.join(FONT_DIR, f));
    F = { reg: load('serif-regular.ttf'), bold: load('serif-bold.ttf'), it: load('serif-italic.ttf'), black: load('display-black.ttf'), cond: load('display-cond-bold.ttf') };
  }
  return F;
}
const INK = '#17140f';
const PAPER = '#f2ead8';
const GREEN = '#1d6b38';
const RED = '#a11d1a';
const W = 1200;
const M = 40;

// A small drawing context: text as paths, word wrap from the font's own metrics, and the
// characters the fonts can't draw (the test fails on any).
function canvas() {
  const f = fonts();
  const out = [];
  const missing = new Set();
  // A character the font can't draw (a player's emoji, an exotic letter in a company name) is noted for
  // the test and left out, never printed as an empty box.
  const check = (font, s) => {
    let ok = '';
    for (const ch of s) { if (ch.trim() && font.font.charToGlyph(ch).index === 0) missing.add(ch); else ok += ch; }
    return ok;
  };
  const width = (font, s, size, ls = 0) => font.getMetrics(s, { fontSize: size, letterSpacing: ls, kerning: true }).width;
  const text = (font, s, x, y, size, { align = 'left', fill = INK, ls = 0 } = {}) => {
    s = check(font, String(s));
    out.push(`<path fill="${fill}" d="${font.getD(s, { x, y, fontSize: size, anchor: `${align} baseline`, letterSpacing: ls, kerning: true })}"/>`);
  };
  const fit = (font, s, size, max, ls = 0) => {
    s = String(s);
    if (width(font, s, size, ls) <= max) return s;
    while (s.length > 1 && width(font, `${s}…`, size, ls) > max) s = s.slice(0, -1).trimEnd();
    return `${s}…`;
  };
  const wrap = (font, s, size, max, lines = 99) => {
    const out2 = [];
    let cur = '';
    for (const w of String(s).split(/\s+/).filter(Boolean)) {
      const next = cur ? `${cur} ${w}` : w;
      if (cur && width(font, next, size) > max) { out2.push(cur); cur = w; } else cur = next;
    }
    if (cur) out2.push(cur);
    if (out2.length > lines) { out2.length = lines; out2[lines - 1] = fit(font, `${out2[lines - 1]} …`, size, max).replace(/ …$/, '…'); }
    return out2;
  };
  const raw = (s) => out.push(s);
  // a text path as a string, for the pictures: str(s, x, y, size, { font: 'bold', align, fill })
  const str = (s, x, y, size, { font = 'bold', align = 'center', fill = INK, ls = 0 } = {}) => {
    s = check(f[font], String(s));
    return `<path fill="${fill}" d="${f[font].getD(s, { x, y, fontSize: size, anchor: `${align} baseline`, letterSpacing: ls, kerning: true })}"/>`;
  };
  const rule = (x1, y1, x2, y2, w = 1, color = INK) => out.push(`<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${color}" stroke-width="${w}"/>`);
  const tri = (x, y, up, size, fill) => out.push(up
    ? `<path fill="${fill}" d="M${x} ${y}l${size / 2} ${-size}l${size / 2} ${size}z"/>`
    : `<path fill="${fill}" d="M${x} ${y - size}l${size} 0l${-size / 2} ${size}z"/>`);
  return { f, out, missing, text, fit, wrap, width, raw, rule, tri, str };
}

function sparkPath(pts, x, y, w, h) {
  const lo = Math.min(...pts);
  const hi = Math.max(...pts);
  const span = hi - lo || 1;
  return pts.map((v, i) => `${i ? 'L' : 'M'}${(x + (i / Math.max(1, pts.length - 1)) * w).toFixed(1)} ${(y + h - ((v - lo) / span) * h).toFixed(1)}`).join('');
}

function layout(pg, wd) {
  const c = canvas();
  const { f, text, wrap, fit, rule, tri, raw } = c;
  const colour = (x) => (x > 0 ? GREEN : x < 0 ? RED : INK);
  let y = 46;

  // folio line
  text(f.bold, UP(`Έτος Α' · Φύλλο ${pg.issue}${pg.final ? ' · Έκτακτη έκδοση' : ''}`), M, y, 14, { ls: 0.08 });
  text(f.bold, UP(elDate(pg.printed, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })), W / 2, y, 14, { align: 'center', ls: 0.08 });
  text(f.bold, UP('Τιμή: 1 νιφάδα'), W - M, y, 14, { align: 'right', ls: 0.08 });
  rule(M, y + 10, W - M, y + 10);
  // masthead
  y += 108;
  const mastSize = Math.min(104, (104 * (W - 2 * M)) / c.width(f.black, NAME, 104));
  text(f.black, NAME, W / 2, y, mastSize, { align: 'center' });
  y += 34;
  text(f.it, 'Η εφημερίδα του Χρηματιστηρίου του Αγίου Κάιν · Ό,τι δεν τυπώθηκε, δεν έγινε', W / 2, y, 19, { align: 'center' });
  y += 16;
  rule(M, y, W - M, y, 3);
  rule(M, y + 6, W - M, y + 6, 1);
  y += 6;
  if (pg.final) {
    raw(`<rect x="${M}" y="${y + 8}" width="${W - 2 * M}" height="40" fill="${RED}"/>`);
    text(f.bold, UP('Αποκλειστικό · Τελευταία συνεδρίαση · Όλα τα αποτελέσματα'), W / 2, y + 36, 20, { align: 'center', fill: PAPER, ls: 0.1 });
    y += 48;
  }
  // index strip
  y += 34;
  const ich = pg.index.close / pg.index.open - 1;
  const cells = [
    ['Γενικός Δείκτης', num(pg.index.close), ich],
    [pg.aade.day != null ? 'ΑΑΔΕ σήμερα' : 'ΑΑΔΕ από την έναρξη', snow(pg.aade.day ?? pg.aade.total), null],
    ['Εισηγμένες', String(pg.listed), null],
    ['Πτωχεύσεις', String(pg.busts.length), null],
  ];
  const cw = (W - 2 * M) / cells.length;
  cells.forEach(([label, val, ch], i) => {
    const x = M + i * cw + 4;
    text(f.bold, UP(label), x, y - 4, 12, { ls: 0.1 });
    text(f.cond, val, x, y + 20, 22);
    if (ch != null) {
      const vx = x + c.width(f.cond, val, 22) + 12;
      tri(vx, y + 18, ch >= 0, 12, colour(ch));
      text(f.cond, pct(ch), vx + 18, y + 20, 22, { fill: colour(ch) });
    }
    if (i) rule(M + i * cw - 6, y - 18, M + i * cw - 6, y + 24);
  });
  y += 36;
  rule(M, y, W - M, y);

  // ---- main: story on the left, the day's numbers on the right
  const LW = 730;
  const RX = M + LW + 30;
  const RW = W - M - RX;
  let ly = y + 58;
  const hl = wrap(f.black, wd.title, 52, LW, 3);
  hl.forEach((s, i) => text(f.black, s, M, ly + i * 58, 52));
  ly += (hl.length - 1) * 58 + 40;
  for (const s of wrap(f.it, wd.deck, 22, LW, 3)) { text(f.it, s, M, ly, 22); ly += 30; }
  ly += 6;
  const PH = 330;
  raw(`<g transform="translate(${M} ${ly})">${art(wd.pic, LW, PH, seeded(pg.key), c.str, { up: pg.gainers, down: pg.losers, board: pg.board })}</g>`);
  raw(`<rect x="${M}" y="${ly}" width="${LW}" height="${PH}" fill="none" stroke="${INK}" stroke-width="2"/>`);
  ly += PH + 22;
  text(f.it, fit(f.it, wd.caption, 15, LW), M, ly, 15);
  ly += 14;
  rule(M, ly, M + LW, ly);
  ly += 28;
  // the story, in two columns
  const colW = (LW - 30) / 2;
  const lines = [];
  for (const para of wd.story) { lines.push(...wrap(f.reg, para, 17, colW).map((s) => ({ s }))); lines.push({ gap: true }); }
  while (lines.at(-1)?.gap) lines.pop();
  const per = Math.ceil(lines.length / 2);
  const LH = 24;
  let bottomY = ly;
  [lines.slice(0, per), lines.slice(per)].forEach((col, ci) => {
    let yy = ly;
    for (const l of col) { if (l.gap) { yy += 10; continue; } text(f.reg, l.s, M + ci * (colW + 30), yy, 17); yy += LH; }
    bottomY = Math.max(bottomY, yy);
  });
  rule(M + colW + 15, ly - 18, M + colW + 15, bottomY - 14);
  ly = bottomY + 4;
  // the archive photo
  raw(`<g transform="translate(${M} ${ly})">${art(wd.photo, LW, PH, seeded(`${pg.key}-photo`), c.str, { up: pg.gainers, down: pg.losers, board: pg.board })}</g>`);
  raw(`<rect x="${M}" y="${ly}" width="${LW}" height="${PH}" fill="none" stroke="${INK}" stroke-width="2"/>`);
  ly += PH + 22;
  text(f.it, fit(f.it, wd.photo_caption, 15, LW), M, ly, 15);
  ly += 20;

  let ry = y + 40;
  const box = (title, list) => {
    text(f.bold, UP(title), RX, ry, 15, { ls: 0.1 });
    rule(RX, ry + 8, RX + RW, ry + 8, 2);
    ry += 36;
    if (!list.length) { text(f.it, 'Καμία.', RX, ry, 16); ry += 30; return; }
    for (const g of list) {
      text(f.cond, g.t, RX, ry, 19);
      text(f.cond, pct(g.chg), RX + RW, ry, 19, { align: 'right', fill: colour(g.chg) });
      raw(`<path d="${sparkPath(g.spark, RX + 78, ry - 17, 110, 18)}" fill="none" stroke="${colour(g.chg)}" stroke-width="1.6"/>`);
      text(f.reg, fit(f.reg, g.name, 13, RW), RX, ry + 18, 13);
      ry += 44;
    }
    ry += 8;
  };
  box(pg.final ? 'Οι κερδισμένες της χρονιάς' : 'Κέρδη ημέρας', pg.gainers);
  box(pg.final ? 'Οι χαμένες της χρονιάς' : 'Απώλειες ημέρας', pg.losers);
  // the index chart
  text(f.bold, UP('Γενικός Δείκτης'), RX, ry, 15, { ls: 0.1 });
  rule(RX, ry + 8, RX + RW, ry + 8, 2);
  ry += 22;
  const CH = 170;
  const vals = pg.index.series.map(([, v]) => v);
  const lo = Math.min(...vals);
  const hi = Math.max(...vals);
  const pad = (hi - lo) * 0.12 || 5;
  const yOf = (v) => ry + CH - ((v - (lo - pad)) / (hi - lo + 2 * pad)) * CH;
  for (let k = 0; k <= 3; k++) {
    const v = lo - pad + ((hi - lo + 2 * pad) * k) / 3;
    rule(RX, yOf(v), RX + RW - 52, yOf(v), 0.6, '#8b8170');
    text(f.cond, num(v, 0), RX + RW, yOf(v) + 5, 13, { align: 'right' });
  }
  const t0 = pg.index.series[0][0];
  const t1 = pg.index.series.at(-1)[0];
  const xOf = (t) => RX + ((t - t0) / (t1 - t0 || 1)) * (RW - 56);
  const d = pg.index.series.map(([t, v], i) => `${i ? 'L' : 'M'}${xOf(t).toFixed(1)} ${yOf(v).toFixed(1)}`).join('');
  raw(`<path d="${d}L${xOf(t1).toFixed(1)} ${ry + CH}L${xOf(t0).toFixed(1)} ${ry + CH}Z" fill="${INK}" fill-opacity="0.08"/>`);
  raw(`<path d="${d}" fill="none" stroke="${INK}" stroke-width="2.2" stroke-linejoin="round"/>`);
  rule(RX, ry + CH, RX + RW - 52, ry + CH, 1.2);
  const tl = (t) => (pg.final ? elDate(t, { day: 'numeric', month: 'numeric' }) : `${elDate(t, { day: 'numeric', month: 'numeric' })} ${elDate(t, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })}`);
  text(f.cond, tl(t0), RX, ry + CH + 18, 13);
  text(f.cond, tl(t1), RX + RW - 52, ry + CH + 18, 13, { align: 'right' });
  ry += CH + 50;
  // the riskiest bonds
  text(f.bold, UP('Ομόλογα υψηλού κινδύνου'), RX, ry, 15, { ls: 0.1 });
  rule(RX, ry + 8, RX + RW, ry + 8, 2);
  ry += 34;
  if (!pg.risky.length) { text(f.it, 'Όλες οι εταιρείες φαίνονται υγιείς. Φαίνονται.', RX, ry, 15); ry += 28; }
  for (const r of pg.risky) {
    text(f.cond, r.t, RX, ry, 18);
    text(f.cond, `${num(r.rate * 100, 1)}% τη μέρα`, RX + RW, ry, 18, { align: 'right', fill: RED });
    text(f.reg, fit(f.reg, `${r.name}, στις ${num(r.p)}`, 13, RW), RX, ry + 18, 13);
    ry += 42;
  }
  // the tipster, under the bonds, his portrait beside the head
  ry += 14;
  raw(`<g transform="translate(${RX + RW - 52} ${ry - 42})">${art('sigouros', 52, 52, seeded('sigouros'), c.str)}</g>`);
  const th = UP('Τα σίγουρα του κ. Σίγουρου');
  text(f.bold, th, RX, ry, Math.min(15, (15 * (RW - 62)) / c.width(f.bold, th, 15, 0.1)), { ls: 0.1 });
  rule(RX, ry + 8, RX + RW, ry + 8, 2);
  ry += 34;
  const rnote = (str, size = 15, font = f.it) => { for (const l of wrap(font, str, size, RW)) { text(font, l, RX, ry, size); ry += 21; } ry += 4; };
  if (pg.final) rnote('Ο κ. Σίγουρος ζητά συγγνώμη για όλες τις προβλέψεις της χρονιάς και ανακοινώνει ότι του χρόνου θα πετύχει.', 15, f.reg);
  else {
    for (const tip of wd.tips) {
      text(f.cond, tip.t, RX, ry, 18);
      text(f.bold, tip.call, RX + RW, ry, 14, { align: 'right', fill: tip.call === 'ΑΓΟΡΑ' ? GREEN : RED, ls: 0.1 });
      ry += 20;
      rnote(tip.why, 14);
    }
    rnote(wd.tip_note, 12, f.it);
  }
  rule(RX - 15, y + 16, RX - 15, Math.max(ly, ry) - 10);

  // ---- the board
  y = Math.max(ly, ry) + 16;
  rule(M, y, W - M, y, 3);
  rule(M, y + 6, W - M, y + 6, 1);
  y += 40;
  text(f.black, pg.final ? 'Το ταμπλό στο καμπανάκι της λήξης' : 'Το ταμπλό στο κλείσιμο', M, y, 28);
  text(f.it, pg.final ? 'τιμή κλεισίματος · μεταβολή από την πρώτη μέρα' : 'τιμή στις 00:00 · μεταβολή ημέρας', W - M, y, 15, { align: 'right' });
  y += 26;
  const BC = 3;
  const bw = (W - 2 * M - 2 * 30) / BC;
  const rowsPer = Math.ceil(pg.board.length / BC);
  pg.board.forEach((r, i) => {
    const col = Math.floor(i / rowsPer);
    const x = M + col * (bw + 30);
    const yy = y + (i % rowsPer) * 25 + 18;
    if ((i % rowsPer) % 2 === 0) raw(`<rect x="${x - 4}" y="${yy - 18}" width="${bw + 8}" height="25" fill="${INK}" fill-opacity="0.05"/>`);
    text(f.cond, r.t, x, yy, 16);
    text(f.reg, fit(f.reg, r.name, 13, bw - 190), x + 62, yy - 1, 13);
    text(f.cond, num(r.p), x + bw - 70, yy, 16, { align: 'right' });
    text(f.cond, pct(r.chg), x + bw, yy, 16, { align: 'right', fill: colour(r.chg) });
  });
  for (let k = 1; k < BC; k++) rule(M + k * (bw + 30) - 15, y, M + k * (bw + 30) - 15, y + rowsPer * 25 + 4);
  y += rowsPer * 25 + 30;

  // ---- people, funerals, the tipster
  rule(M, y, W - M, y, 3);
  rule(M, y + 6, W - M, y + 6, 1);
  y += 42;
  const tw = (W - 2 * M - 30) / 2;
  const colX = [M, M + tw + 30];
  const heads = [pg.final ? 'Οι μεγάλοι νικητές' : 'Οι Μεγιστάνες', 'Νεκρολογίες'];
  heads.forEach((h, i) => text(f.black, h, colX[i], y, 24));
  const ys = [y + 34, y + 34];
  const row = (i, left, right, { fill = INK, font = f.reg, size = 16 } = {}) => {
    const rw = right ? c.width(f.cond, right, 16) + 10 : 0;
    text(font, fit(font, left, size, tw - rw), colX[i], ys[i], size);
    if (right) text(f.cond, right, colX[i] + tw, ys[i], 16, { align: 'right', fill });
    ys[i] += 24;
  };
  const note = (i, s, size = 15, font = f.it) => { for (const l of wrap(font, s, size, tw)) { text(font, l, colX[i], ys[i], size); ys[i] += 21; } ys[i] += 4; };
  // column 1: players
  if (pg.final) {
    pg.winners.forEach((r, k) => row(0, `${k + 1}. ${r.name}`, `+${snow(r.net)}`, { fill: GREEN }));
    if (!pg.winners.length) note(0, 'Κανείς δεν βγήκε κερδισμένος. Εκτός από την ΑΑΔΕ.');
    if (pg.loser) { ys[0] += 6; note(0, 'Ο μεγάλος χαμένος:', 14, f.bold); row(0, pg.loser.name, snow(pg.loser.net), { fill: RED }); }
  } else {
    pg.rich.forEach((r, k) => row(0, `${k + 1}. ${r.name}`, snow(r.value)));
    if (!pg.rich.length) note(0, 'Κανένα χαρτοφυλάκιο απόψε. Όλοι κρατάνε μετρητά κάτω από το στρώμα.');
  }
  ys[0] += 6;
  if (pg.followed) note(0, `Τους περισσότερους ακολούθους: ${pg.followed.name} (${pg.followed.n}).`);
  if (pg.best) note(0, `Η καλύτερη κίνηση: ${pg.best.name}, +${snow(pg.best.net)}${pg.best.t ? ` (${pg.best.t})` : ''}.`);
  if (pg.worst) note(0, `Η χειρότερη: ${pg.worst.name}, ${snow(pg.worst.net)}${pg.worst.t ? ` (${pg.worst.t})` : ''}.`);
  if (pg.busy) note(0, `Ο πιο πολυάσχολος: ${pg.busy.name}, ${pg.busy.n} κινήσεις.`);
  // column 2: bankruptcies and the taxman
  if (pg.busts.length) {
    for (const b of pg.busts) {
      raw(`<rect x="${colX[1]}" y="${ys[1] - 16}" width="${tw}" height="${68}" fill="none" stroke="${INK}" stroke-width="3"/>`);
      text(f.bold, UP('Απεβίωσε'), colX[1] + tw / 2, ys[1] + 4, 13, { align: 'center', ls: 0.15 });
      text(f.black, fit(f.black, b.name, 19, tw - 20), colX[1] + tw / 2, ys[1] + 28, 19, { align: 'center' });
      text(f.it, `στις ${num(b.price)} μονάδες${b.relisted ? ' · ξαναγεννιέται στις 100' : ''}`, colX[1] + tw / 2, ys[1] + 46, 13, { align: 'center' });
      ys[1] += 84;
    }
  } else note(1, 'Καμία κηδεία απόψε. Οι νεκροθάφτες της αγοράς έπαιξαν τάβλι.');
  ys[1] += 6;
  raw(`<g transform="translate(${colX[1]} ${ys[1] - 18})">${art('taxman', 44, 44, seeded('taxman'), c.str)}</g>`);
  text(f.bold, UP('Ο φοροεισπράκτορας'), colX[1] + 54, ys[1] + 10, 14, { ls: 0.1 });
  ys[1] += 40;
  note(1, `Η ΑΑΔΕ κράτησε ${snow(pg.aade.day ?? pg.aade.total)} νιφάδες ${pg.aade.day != null ? 'σήμερα' : 'από την έναρξη'}${pg.aade.day != null ? `, ${snow(pg.aade.total)} συνολικά` : ''}. Το 5% σε κάθε συναλλαγή, χωρίς εξαιρέσεις, χωρίς χαμόγελο.`, 15, f.reg);
  y = Math.max(...ys) + 10;
  rule(M, y, W - M, y, 1);
  y += 22;
  text(f.it, 'Οι τιμές είναι του Χρηματιστηρίου του Αγίου Κάιν. Το παιχνίδι του χιονιού, Athens Through Time. Η ΑΑΔΕ παρακρατεί 5% σε κάθε συναλλαγή.', W / 2, y, 13, { align: 'center' });
  y += 24;
  return { c, H: Math.ceil(y) };
}

// The page as SVG (+ the characters the fonts lack, for the test), then as PNG.
function svgOf(pg, wd = words(pg)) {
  const { c, H } = layout(pg, wd);
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">`
    + `<rect width="${W}" height="${H}" fill="${PAPER}"/>${c.out.join('')}</svg>`;
  return { svg, missing: [...c.missing] };
}
async function render(pg, wd) {
  const sharp = require('sharp');
  const { svg } = svgOf(pg, wd);
  return sharp(Buffer.from(svg)).png({ palette: true, quality: 90, colours: 64 }).toBuffer();
}

// ---------- I/O: the edition, and the post ----------
const utc = (ms) => new Date(ms).toISOString().slice(0, 23).replace('T', ' ');
const LATCH = 'snow_paper_last'; // { key, aade, base, final }: the last edition sent, the ΑΑΔΕ total then and when its day began

// The edition at `cut` (or the final one once the market has closed), ready to post.
// cut: the Athens midnight that ends the day (the job, "send now") or now (a preview of tonight's).
async function edition(pool, { cut = dayStart(Date.now()), ai = true, final = null, getSetting } = {}) {
  const game = require('./snowGame');
  const season = game.seasonKey();
  const [[row]] = await pool.query('SELECT state FROM snow_market WHERE season = ?', [season]);
  if (!row) return null;
  const m = JSON.parse(row.state);
  const isFinal = final ?? !!m.closed;
  if (isFinal && !m.closed) return null;
  const to = isFinal ? m.closed_ms : cut;
  const from = isFinal ? m.created_ms : Math.max(m.created_ms, dayStart(to - 1));
  if (to <= m.created_ms) return null;
  const [trades] = await pool.query(
    'SELECT character_id, kind, ticker, net FROM snow_market_trades WHERE season = ? AND at_utc >= ? AND at_utc < ?',
    [season, utc(from), utc(to)]);
  let prev = null;
  try { prev = JSON.parse((await getSetting(LATCH, '')) || 'null'); } catch { prev = null; }
  // the ΑΑΔΕ total when the day began: the last edition's, or (resending that same day) the one before it
  const key = isFinal ? 'final' : dateKey(to - 1);
  const base = isFinal ? null : prev?.key === key ? prev.base : prev?.aade;
  const pg = build(m, { cut: to, trades, prev: base != null ? { aade: base } : null, final: isFinal });
  const plain = words(pg);
  const wd = ai ? await aiWords(pg, plain) : plain;
  // what the job and "Send now" write to LATCH once they post it
  const latch = { key, aade: pg.snapshot.aade, base: base ?? null, final: isFinal };
  return { pg, wd, latch, png: await render(pg, wd) };
}

// Posts an edition to the news channel (the one the news and announcements use). Throws on failure,
// so the job records it and Admin > Snow shows it.
// Discord only: the paper is read there and nowhere on the portal (user 12-21), so the post carries no link.
async function post(ed, { getSetting, send = require('./discord').sendDiscordChannelMessage }) {
  if ((await getSetting('discord_enabled', 'true')) !== 'true') throw new Error('Discord broadcasting is turned off');
  const channelId = await getSetting('discord_channel_id', null);
  if (!channelId) throw new Error('No Discord news channel configured');
  const { pg, wd, png } = ed;
  const name = `sofokleous-street-journal-${pg.key}.png`;
  return send(channelId, {
    content: `**${NAME}**${pg.final ? ', έκτακτη έκδοση' : `, φύλλο ${pg.issue}`}: ${wd.title}`,
    _customFile: { name, type: 'image/png', data: png },
  });
}

module.exports = { NAME, LATCH, build, words, aiWords, render, svgOf, edition, post, dayStart, dateKey, priceAt };
