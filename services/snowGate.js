// services/snowGate.js
//
// Η Πύλη του Ηλυσίου: the snow game's inspection puzzle with stakes (routes/snow.js
// /api/snow/gate, front/src/components/SnowGate.jsx), in the spirit of Papers,
// Please. Open from the day the Helpers' union opens until their strike ends
// (app_settings snow_strike). The player is the doorman of the Ηλύσιο: strikers
// queue with their union card and the player checks each one against the union's
// ledger. Let in only whoever is in the ledger with the same trade and card
// number, carries today's stamp, and has a card that has not expired; everyone
// else is a scab with a forged card and stays outside.
//
// The player stakes a share of the snow they hold; a bigger stake means a longer
// queue, a bigger ledger, less time per card, and a bigger win. The server builds
// the whole queue from (tier, seed), never sends which cards are forged, and
// re-builds it to judge the decisions. Pure: tests in tests/snowGate.test.js.

// share = of the balance staked; boost = extra on the profit part of the payout.
const TIERS = [
  { id: 0, name: 'Δόκιμος Θυρωρός', share: 0.01, boost: 0, applicants: 8, ledger: 6, secs: 14 },
  { id: 1, name: 'Θυρωρός', share: 0.05, boost: 0.25, applicants: 10, ledger: 8, secs: 12 },
  { id: 2, name: 'Επικεφαλής της Πύλης', share: 0.1, boost: 0.5, applicants: 12, ledger: 10, secs: 10 },
  { id: 3, name: 'Αρχιθυρωρός', share: 0.25, boost: 0.75, applicants: 14, ledger: 12, secs: 8 },
  { id: 4, name: 'Θυρωρός του Ηλυσίου', share: 0.5, boost: 1, applicants: 16, ledger: 14, secs: 6 },
];
const MIN_STAKE = 100;
const MIN_MS_PER_CARD = 1000;       // nobody checks a card faster than this: the rest of a too-quick report is wrong
const RUN_MAX_MS = 15 * 60 * 1000;  // a round older than this can't be finished
const ROUNDS_PER_HOUR = 12;         // a skill game with a payout: a ceiling on how fast it can be milked

const FIRST = ['Νίκος', 'Μαρία', 'Γιώργος', 'Ελένη', 'Δημήτρης', 'Κατερίνα', 'Σπύρος', 'Σοφία', 'Θανάσης', 'Ιωάννα', 'Στέλιος', 'Αγγελική', 'Μανώλης', 'Φωτεινή', 'Παναγιώτης', 'Δήμητρα', 'Αλέξης', 'Χριστίνα', 'Βασίλης', 'Ευτυχία'];
const LAST = ['Δημητρίου', 'Νικολάου', 'Γεωργίου', 'Αθανασίου', 'Ιωάννου', 'Παύλου', 'Στεφάνου', 'Χρήστου', 'Θεοδώρου', 'Αντωνίου', 'Ανδρέου', 'Πέτρου']; // all unisex
const TRADES = ['Φτυαράς', 'Εκχιονιστής', 'Παγοθραύστης', 'Αλατιστής', 'Οδηγός Εκχιονιστικού', 'Σκουπιδιάρης', 'Καθαριστής Πεζοδρομίων', 'Χιονοδρόμος'];
const STAMPS = [{ id: 'star', name: 'Αστέρι' }, { id: 'moon', name: 'Φεγγάρι' }, { id: 'shield', name: 'Ασπίδα' }];
const GOOD_EXPIRY = ['12/2026', '01/2027', '03/2027', '06/2027'];
const BAD_EXPIRY = ['11/2026', '09/2026', '06/2026', '12/2025'];
const FLAWS = ['name', 'number', 'trade', 'stamp', 'expired'];
const FLAW_TEXT = {
  name: 'Δεν υπάρχει στο μητρώο.',
  number: 'Ο αριθμός κάρτας δεν ταιριάζει με το μητρώο.',
  trade: 'Το επάγγελμα δεν ταιριάζει με το μητρώο.',
  stamp: 'Λάθος σφραγίδα.',
  expired: 'Η κάρτα έχει λήξει.',
};
// Small talk, handed out at random: it never says who is forged.
const TALK = [
  'Κάνει κρύο. Μπορούμε να μπούμε;', 'Έφερα και κρασί για τον Κίωνα.', 'Είναι αυτή η ουρά για το Ηλύσιο;', 'Δουλεύω από χθες χωρίς ύπνο.',
  'Τα χέρια μου είναι πάγος.', 'Μου είπαν ότι θα υπάρχει και θέρμανση.', 'Η κάρτα είναι δική μου, ορκίζομαι.', 'Βιάζομαι, με περιμένουν μέσα.',
];

// Seeded PRNG (mulberry32): the same seed always builds the same queue.
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// The whole round, server side: ledger (name, trade, no), today's stamp, the queue of cards
// (name, trade, no, expiry, stamp, talk) and for each card whether it is forged and how.
function build(tierId, seed) {
  const tier = TIERS[tierId];
  if (!tier) return null;
  const r = rng(seed);
  const pick = (a) => a[Math.floor(r() * a.length)];
  const shuffle = (a) => { for (let i = a.length - 1; i > 0; i -= 1) { const j = Math.floor(r() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
  const no = () => String(1000 + Math.floor(r() * 9000));
  const names = new Set();
  const fresh = () => { let n; do n = `${pick(FIRST)} ${pick(LAST)}`; while (names.has(n)); names.add(n); return n; };

  const stamp = pick(STAMPS);
  const ledger = Array.from({ length: tier.ledger }, () => ({ name: fresh(), trade: pick(TRADES), no: no() }));
  // the user's running joke: two different Καληφώνη. One is a member, the other tries to use her card.
  const egg = tier.id >= 1 && r() < 0.5;
  if (egg) { ledger[0] = { name: 'Γαριφαλιά Καληφώνη', trade: ledger[0].trade, no: ledger[0].no }; names.add('Κασσιφώνη Καληφώνη'); }

  const scabs = Math.round(tier.applicants * (0.4 + r() * 0.15));
  const flags = shuffle(Array.from({ length: tier.applicants }, (_, i) => i < scabs));
  const order = shuffle(ledger.map((_, i) => i));
  let next = 0;
  const queue = flags.map((forged) => {
    const m = ledger[order[next++ % order.length]];
    const card = { name: m.name, trade: m.trade, no: m.no, expiry: pick(GOOD_EXPIRY), stamp: stamp.id, talk: pick(TALK), forged: false, flaw: null };
    if (!forged) return card;
    const flaw = pick(FLAWS);
    card.forged = true;
    card.flaw = flaw;
    if (flaw === 'name') card.name = fresh();
    else if (flaw === 'number') { const d = card.no.split(''); const k = Math.floor(r() * 4); d[k] = String((Number(d[k]) + 1 + Math.floor(r() * 8)) % 10); card.no = d.join(''); }
    else if (flaw === 'trade') card.trade = pick(TRADES.filter((t) => t !== m.trade));
    else if (flaw === 'stamp') card.stamp = pick(STAMPS.filter((x) => x.id !== stamp.id)).id;
    else card.expiry = pick(BAD_EXPIRY);
    return card;
  });
  if (egg) { // the other Καληφώνη: not in the ledger, with the member's trade and number
    const i = queue.findIndex((c) => c.forged && c.flaw === 'name');
    const g = ledger[0];
    if (i >= 0) Object.assign(queue[i], { name: 'Κασσιφώνη Καληφώνη', trade: g.trade, no: g.no, talk: 'Όχι, δεν είμαι η Γαριφαλιά. Είμαι η άλλη Καληφώνη.' });
  }
  return { tier, stamp, ledger, queue };
}

// What the player gets: everything printed on the cards, never which are forged.
function publicRound(b) {
  return {
    stamp: b.stamp, ledger: b.ledger, secs: b.tier.secs, total: b.queue.length,
    cards: b.queue.map(({ name, trade, no, expiry, stamp, talk }) => ({ name, trade, no, expiry, stamp, talk })),
  };
}

// The decisions ('in' | 'out' | null for a card left to time out) judged against the queue.
// Cards past what the elapsed time allows count as wrong. `wrong` lists each mistake with its reason.
function judge(b, decisions, elapsedMs) {
  const allowed = Math.max(0, Math.floor(elapsedMs / MIN_MS_PER_CARD));
  const given = Array.isArray(decisions) ? decisions : [];
  const wrong = [];
  b.queue.forEach((c, i) => {
    const d = i < allowed ? given[i] : null;
    const right = c.forged ? 'out' : 'in';
    if (d !== right) wrong.push({ i, name: c.name, forged: c.forged, reason: c.forged ? FLAW_TEXT[c.flaw] : 'Η κάρτα ήταν σωστή.', you: d === 'in' || d === 'out' ? d : null });
  });
  const total = b.queue.length;
  return { total, mistakes: wrong.length, correct: total - wrong.length, wrong };
}

// What comes back of the stake by mistakes, before the tier's boost on the profit.
const MULT = [2.2, 1.4, 1, 0.5];
const multFor = (mistakes) => (mistakes < MULT.length ? MULT[mistakes] : 0);
function payout(stake, mistakes, tierId) {
  const tier = TIERS[tierId];
  if (!tier) return 0;
  const m = multFor(mistakes);
  return Math.floor(stake * (m > 1 ? 1 + (m - 1) * (1 + tier.boost) : m));
}

module.exports = { TIERS, MIN_STAKE, RUN_MAX_MS, ROUNDS_PER_HOUR, MULT, FLAWS, build, publicRound, judge, payout };
