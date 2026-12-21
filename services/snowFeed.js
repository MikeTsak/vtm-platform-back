// services/snowFeed.js
//
// The snow game's live news bar (GET /api/snow/feed, SnowGame.jsx shows every
// other line from here): other players' moments from snow_events, leaderboard
// drama, what Athens is doing right now, countdowns and your own numbers, and
// made-up gossip about players. Character names only; hidden characters and
// admin practice saves (no characters row) never appear.
const game = require('./snowGame');

const BIG = [[1e33, 'decillion'], [1e30, 'nonillion'], [1e27, 'octillion'], [1e24, 'septillion'], [1e21, 'sextillion'],
  [1e18, 'quintillion'], [1e15, 'quadrillion'], [1e12, 'trillion'], [1e9, 'billion'], [1e6, 'million']];
function big(n) {
  n = Number(n) || 0;
  if (n >= 1e36) return n.toExponential(2);
  for (const [v, name] of BIG) if (n >= v) return `${(Math.floor((n / v) * 100) / 100).toLocaleString('en-US')} ${name}`;
  return Math.floor(n).toLocaleString('en-US');
}
const ord = (n) => `${n}${['th', 'st', 'nd', 'rd'][(n % 100 > 10 && n % 100 < 14) || n % 10 > 3 ? 0 : n % 10]}`;
// First names only, except the Prince: Αντρέας Μαρνέζος / Andreas Marnezos is
// always "Marnezos" (user's rule), whichever alphabet or accents the sheet uses.
const plain = (n) => n.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
function first(n) {
  const parts = String(n || '').trim().split(/\s+/);
  if (/marnez|μαρνεζ/.test(plain(parts.join(' ')))) return /[α-ω]/.test(plain(parts.join(' '))) ? 'Μαρνέζος' : 'Marnezos';
  return parts[0];
}

const HELPER_NAME = new Map(game.HELPERS.map((h) => [h.id, h.name]));
const TOOL_NAME = new Map(game.TOOLS.map((t) => [t.id, t.name]));
const BADGE_NAME = new Map(game.ACHIEVEMENTS.map((a) => [a.id, a.name]));
const GIFT_BADGES = new Set(['gift', 'santa']);
const PERK_NAME = new Map(game.PERKS.map((p) => [p.id, p.name]));
const BIG_HELPERS = new Set(['metro', 'kotes', 'kallikantzaroi', 'rumors', 'alter', 'nekropoli', 'triandria', 'grigorios', 'vasileios', 'hades', 'sanatorio', 'kassifoni', 'mages', 'therian', 'kronos', 'bloodhunt', 'sun']);

function moment(e, n) {
  switch (e.kind) {
    case 'unlock': return e.ref === 'auto' ? `${n} just joined the snow. Welcome.` : `${n} just found the golden snowflake. Welcome to the snow.`;
    case 'tool': return e.ref === 'plow' ? `${n} is now driving the Prince's Plow. Get off the road.` : `${n} upgraded to ${TOOL_NAME.get(e.ref) || 'a better tool'}.`;
    case 'helper': return `${n} just hired ${HELPER_NAME.get(e.ref)}.`;
    case 'diablerie': return `${n} committed Diablerie (level ${e.ref}). Nobody saw anything.`;
    // badges earned by gifting would date a secret admirer's gift: never announced (a plain gift has its own line)
    case 'badge': if (GIFT_BADGES.has(e.ref)) return null; return game.SECRET_IDS.has(e.ref) ? `${n} found a secret badge.` : `${n} earned «${BADGE_NAME.get(e.ref) || e.ref}».`;
    case 'golden': return e.ref === 'lucky' ? `${n} caught a golden flake worth ${big(e.amount)} snow.` : `${n} caught a golden flake: ${game.BUFFS[e.ref]?.name || e.ref}!`;
    case 'hunter': return e.ref === 'win' ? `${n} outran the Hunters and kept the snow.` : `The Hunters caught ${n}. Thoughts and prayers.`;
    case 'beast': return `${n} frenzied over snow. Give them some space.`;
    case 'perk': return `${n} sealed a Blood Bond: ${PERK_NAME.get(e.ref) || e.ref}.`;
    case 'gift': return `${n} sent someone snow. ΑΑΔΕ took its 10%.`;
    case 'breach': return e.ref === 'fail' ? `Footprints in the snow outside ${n}'s haven. The Sheriff is asking questions.` : null;
    default: return null;
  }
}

// Made up, for laughs. {a} and {b} are two different active players' first
// names. Greek, worded so it works for any name and gender: no article before
// a name, no gendered word about the player.
const GOSSIP = [
  '{a} έκλεψε το γάλα και τα κουλουράκια που είχαν αφήσει για τον Άγιο Βασίλη. Ο Άγιος Βασίλης κάνει μήνυση.',
  '{a} έφτιαξε χιονάνθρωπο ίδιο τον Πρίγκιπα. Με κορώνα και όλα.',
  '{a} και {b} έπαιξαν χιονοπόλεμο έξω από το Elysium. Το Elysium είναι κλειστό μέχρι νεωτέρας.',
  '{a} ορκίζεται ότι το φτυάρι το πήραν οι Καλικάντζαροι.',
  '{a} φόρεσε σκουφάκι Άγιου Βασίλη στον ghoul. Ο ghoul δεν συναίνεσε.',
  '{a} προσπάθησε να πιει αίμα από χιονάνθρωπο. Μηδέν αστέρια.',
  'Φήμη: {a} κρύβει χιόνι σε αποθήκη στον Πειραιά. Η ΑΑΔΕ «το εξετάζει».',
  '{a} έκανε αγγελάκια στο χιόνι πάνω στην Ακρόπολη. Οι Nosferatu είναι έξαλλοι.',
  '{a} έγραψε γράμμα στον Άγιο Βασίλη και ζήτησε περισσότερο αίμα. Ο Άγιος Βασίλης έχει απορίες.',
  '{a} κόλλησε τη γλώσσα σε μια παγωμένη κολόνα στην Ερμού.',
  '{a} ξαναχάρισε ένα δώρο που είχε πάρει από {b}. {b} το κατάλαβε.',
  '{a} λέει κάλαντα έξω από τη φωλιά που μένει {b} από τη δύση του ηλίου.',
  '{a} και {b} έβαλαν στοίχημα 1.000 χιόνι ότι θα σταματήσει να χιονίζει ως την Παρασκευή. Δεν θα σταματήσει.',
  '{a} λέει ότι τον Ήλιο τον πήρε δώρο. Κανείς δεν το πιστεύει.',
  '{a} έφαγε το τελευταίο μελομακάρονο στο Elysium. {b} τα είδε όλα.',
  '{a} πούλησε ένα «vintage» φτυάρι των Hecata. {b} το αγόρασε. Ήταν από τα Lidl.',
  '{a} μαθαίνει στις Κότες να φτυαρίζουν. Η πρόοδος είναι αργή.',
  '{a} κρέμασε γκι πάνω από την πόρτα του Elysium. {b} έχει περάσει από κάτω τέσσερις φορές.',
  '{a} πήγε να λαδώσει τον οδηγό του Εκχιονιστικού του Πρίγκιπα. Οδηγούσε ο Πρίγκιπας.',
  '{a} είπε το χιόνι «σχέδιο των Ventrue». Οι Ventrue αρνούνται τα πάντα.',
  '{a} πουλάει ζεστή σοκολάτα «με κάτι έξτρα» στο Μοναστηράκι.',
  '{a} έχασε σε χιονοπόλεμο από ένα θνητό παιδάκι. Η Μασκαράδα άντεξε, ο εγωισμός όχι.',
  '{b} κρατάει το φτυάρι που άφησε {a} «για ένα λεπτό». Πάνε δύο νύχτες.',
  'Ανώνυμη πληροφορία: {a} φτυαρίζει το ίδιο πεζοδρόμιο όλη την εβδομάδα.',
  // Greek everyday life
  'Μήνυμα 112: «Αποφύγετε τις μετακινήσεις. {a} φτυαρίζει.»',
  'Η θεία ρώτησε «και πότε θα παντρευτείς;». {a} δεν ξαναφάνηκε στο τραπέζι.',
  '{a} έβαλε στον φραπέ χιόνι αντί για πάγο. Μέτριο, χωρίς γάλα, με αίμα.',
  'Ο Κολυδάς προβλέπει χιόνι και, κατά τόπους, {a}.',
  '{a} βρήκε το φλουρί στη βασιλόπιτα. Ήταν ασήμι. Κάηκε.',
  '«Φάε, παιδί μου, είσαι χλωμό» είπε η γιαγιά. {a} το σκέφτηκε σοβαρά.',
  '{a} πήρε ταξί για Κηφισιά μέσα στο χιόνι. Ο ταξιτζής ζήτησε 80 ευρώ και ένα Boon.',
  // Bureaucracy and ΑΑΔΕ
  '{a} έλαβε πρόστιμο από την ΑΑΔΕ για αδήλωτο χιόνι.',
  '{a} πήγε στο ΚΕΠ για άδεια φτυαρίσματος. Το ραντεβού είναι τον Μάρτιο.',
  '{a} δήλωσε τους ghouls στο Εργάνη. Η επιθεώρηση έρχεται αύριο, βράδυ.',
  'Η ΔΕΗ κόβει το ρεύμα στη φωλιά που μένει {a}. Ρεύμα δεν υπήρχε από το 1987.',
  '{a} ζήτησε επιστροφή φόρου χιονιού στο myΑΑΔΕ. Κατάσταση: «σε επεξεργασία» από το 2019.',
  '{a} περιμένει στην ουρά της εφορίας από τη δύση του ηλίου. Το χαρτάκι γράφει 347.',
  // This season's in-game memes
  '{a} ζήτησε από τον Γιαννάκη συντομία για τη Νεκρόπολη. Κατέληξε στη Γραμμή 4.',
  '{a} ψήφισε Πρόεδρο Snow. Το ψηφοδέλτιο ήταν χιονόμπαλα.',
  '{a} πήρε πρόσκληση για το Death Disco των Καλικάντζαρων. {b} δεν ήταν στη λίστα.',
  '{a} μπήκε στο Στούντιο 54 με χιονέδες. Βγήκε χωρίς.',
  '{a} είδε το Alter να επιστρέφει και έκλεισε την τηλεόραση.',
  '{a} μέτρησε τις Κότες. Βγήκε μία παραπάνω. Κανείς δεν ξέρει από πού ήρθε.',
  '{a} δάνεισε φτυάρι στους δαίμονες της Σαλαμίνας. Δεν το επέστρεψαν ποτέ.',
  '{a} ψώνισε Ventrue από τα Lidl. Ήταν σε προσφορά.',
  // Vampire politics
  'Η Τριανδρία έκανε εκεχειρία. {a} πέταξε χιονόμπαλα στον Κήρυκα.',
  '{a} χρωστάει ένα Boon για ένα φτυάρι. Πιστωτής: {b}. Η Harpy κρατάει σημειώσεις.',
  '{a} έφαγε κλήση από τον Σερίφη για υπερβολική ταχύτητα με έλκηθρο.',
  '{a} ζήτησε από τον Πρίγκιπα να κηρύξει Blood Hunt στον χιονάνθρωπο του γείτονα.',
  '{a} έφερε χιονάνθρωπο ως συνοδό στο Elysium. Η Etiquette δεν λέει τίποτα για αυτό.',
  'Νέο κουτσομπολιό της Harpy: {a} φτυαρίζει μόνο όταν κοιτάει ο Πρίγκιπας.',
  '{a} και {b} μοιράζονται το ίδιο πεζοδρόμιο. Η Τριανδρία ζητά διαπραγματεύσεις.',
];

async function buildFeed(pool, { season, charId }, nowMs = Date.now()) {
  const lines = [];
  const [players] = await pool.query(
    `SELECT g.character_id, g.total, g.tick_ms, g.stats, c.name, c.clan
       FROM snow_game g JOIN ${game.CHARS_SQL} c ON c.id = g.character_id
      WHERE g.season = ? AND ${game.activeSql()} AND (g.last_golden_at IS NOT NULL OR g.total > 0)`,
    [season]
  );
  const byId = new Map(players.map((p) => [p.character_id, p]));
  const name = (id) => first(byId.get(id)?.name);

  // Other players' moments, the last two hours. Big buys only: ghouls are hired all night long.
  const [evs] = await pool.query(
    `SELECT character_id, kind, ref, amount FROM snow_events
      WHERE season = ? AND character_id <> ? AND at_utc >= UTC_TIMESTAMP(3) - INTERVAL 2 HOUR
        AND kind IN ('unlock', 'tool', 'helper', 'diablerie', 'badge', 'golden', 'hunter', 'beast', 'perk', 'gift', 'breach')
      ORDER BY id DESC LIMIT 200`,
    [season, charId]
  );
  const seen = new Set();
  for (const e of evs) {
    if (!byId.has(e.character_id)) continue;
    if (e.kind === 'helper' && !BIG_HELPERS.has(e.ref)) continue;
    const key = `${e.character_id}:${e.kind}:${e.ref}`;
    if (seen.has(key)) continue; // "hired the Sun" once, not for every Sun
    seen.add(key);
    const line = moment(e, name(e.character_id));
    if (line) lines.push(line);
    if (lines.length >= 10) break;
  }

  // Leaderboard drama: the board now vs an hour ago (snow earned in the last two
  // hour buckets taken back off), and where you stand.
  const [recent] = await pool.query(
    `SELECT character_id, SUM(snow) AS snow FROM snow_activity
      WHERE season = ? AND hour_utc >= DATE_FORMAT(UTC_TIMESTAMP() - INTERVAL 1 HOUR, '%Y-%m-%d %H:00:00')
      GROUP BY character_id`,
    [season]
  );
  const gained = new Map(recent.map((r) => [r.character_id, Number(r.snow) || 0]));
  const board = [...players].sort((a, b) => b.total - a.total);
  const before = [...players].sort((a, b) => (b.total - (gained.get(b.character_id) || 0)) - (a.total - (gained.get(a.character_id) || 0)));
  const wasRank = new Map(before.map((p, i) => [p.character_id, i]));
  board.slice(0, 10).forEach((p, i) => {
    const was = wasRank.get(p.character_id);
    if (was > i) {
      const passed = before[i];
      if (passed && passed.character_id !== p.character_id) lines.push(`${first(p.name)} just overtook ${first(passed.name)} for ${ord(i + 1)} place on the Χειμερινή Αυλή.`);
    }
  });
  const meAt = board.findIndex((p) => p.character_id === charId);
  if (meAt === 0 && board[1]) lines.push(`You lead the Χειμερινή Αυλή by ${big(board[0].total - board[1].total)} snow. Everyone is coming for you.`);
  else if (meAt > 0) lines.push(`You are ${big(board[meAt - 1].total - board[meAt].total)} snow behind ${first(board[meAt - 1].name)} for ${ord(meAt)} place.`);
  const clans = new Map();
  for (const p of players) if (p.clan) clans.set(p.clan, (clans.get(p.clan) || 0) + Number(p.total));
  const clanBoard = [...clans].sort((a, b) => b[1] - a[1]);
  if (clanBoard.length > 1) lines.push(`The ${clanBoard[0][0]} lead the clans by ${big(clanBoard[0][1] - clanBoard[1][1])} snow. The ${clanBoard[1][0]} are sharpening their shovels.`);

  // Right now in Athens.
  const active = players.filter((p) => p.tick_ms && nowMs - Number(p.tick_ms) < 3 * 60000).length;
  if (active > 1) lines.push(`${active} vampires are shovelling right now. Athens has never been this clean.`);
  else if (active === 1) lines.push("You're the only one shovelling right now. The city thanks you.");
  const day = game.athens(nowMs);
  const dayStartUtc = new Date(day.dayStart).toISOString().slice(0, 13).replace('T', ' ') + ':00:00';
  const [[today]] = await pool.query(
    `SELECT SUM(a.snow) AS snow, SUM(a.clicks) AS clicks FROM snow_activity a JOIN ${game.CHARS_SQL} c ON c.id = a.character_id
      WHERE a.season = ? AND a.hour_utc >= ? AND ${game.activeSql()}`,
    [season, dayStartUtc]
  );
  if (Number(today?.snow) > 0) lines.push(`Athens has cleared ${big(today.snow)} snow tonight, in ${Number(today.clicks || 0).toLocaleString('en-US')} clicks.`);

  // Countdowns and your own numbers.
  const md = day.md;
  if (day.month === 12 && day.day < 24) {
    const left = 24 - day.day;
    lines.push(`${left} ${left === 1 ? 'night' : 'nights'} to Christmas Eve: every helper works double that night.`);
  }
  if (day.month === 12 && day.day > 24 && day.day < 31) lines.push(`${31 - day.day} nights to New Year's Eve: double snow all night.`);
  if (md === '12-24' || md === '12-31') lines.push('Tonight every helper works double. Shovel like the Prince is watching.');
  const me = players.find((p) => p.character_id === charId);
  if (me) {
    const st = game.parseStats(me.stats);
    if (Number(st.clicks) >= 100) lines.push(`You have clicked ${Number(st.clicks).toLocaleString('en-US')} times this season. Your mouse would like a word.`);
    if (Number(st.play_s) >= 600) lines.push(`You have spent ${Math.round(Number(st.play_s) / 60).toLocaleString('en-US')} minutes shovelling this season. Hunting can wait.`);
    if (Number(st.nights) >= 2) lines.push(`${st.nights} nights in the snow so far. The Beast is impressed.`);
  }

  // Gossip: made up, about two random other players, a few per refresh.
  const others = players
    .filter((p) => p.character_id !== charId && !game.parseStats(p.stats).no_gossip) // opted out of gossip
    .map((p) => first(p.name)).filter(Boolean);
  if (others.length) {
    const pick = () => others[Math.floor(Math.random() * others.length)];
    const pool2 = [...GOSSIP].sort(() => Math.random() - 0.5).slice(0, 4);
    for (const t of pool2) {
      if (t.includes('{b}') && others.length < 2) continue;
      const a = pick();
      let b = pick();
      while (others.length > 1 && b === a) b = pick();
      lines.push(t.replaceAll('{a}', a).replaceAll('{b}', b));
    }
  }
  return { lines };
}

module.exports = { buildFeed, GOSSIP, first, big };
