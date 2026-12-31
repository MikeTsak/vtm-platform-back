// services/snowGame.js
//
// The Christmas snow game's rules (routes/snow.js), a Cookie-Clicker-style idle
// game with a Vampire: the Masquerade twist. Click the big snowball for snow,
// spend it on helpers that make snow every second (also while you're away, up
// to OFFLINE_CAP_SECS), and on tools that make every click count for more.
// Golden snowflakes roll a buff, red ones are a gamble; helper upgrades,
// achievements and Diablerie (prestige) multiply everything; clicking too hard
// wakes the Beast; Masquerade breaches and the Beast make helpers stop.
// Everything is computed here from the server's clock; the browser only
// reports how many times it clicked. Pure functions, so the numbers can be
// tuned and tested without a database. `s` is one player's row, parsed.

// Click tools, bought in order. `click` is snow per click; `share` adds that
// fraction of the snow-per-second to every click (late-game clicks stay worth it).
const TOOLS = [
  { id: 'claws', name: 'Feral Weapons', lore: 'Protean claws. Free, filthy and slow.', click: 1, share: 0, price: 0 },
  { id: 'spade', name: 'Hecata Spade (μεταχειρισμένο)', lore: 'Second-hand. Previous owner: unavailable for comment.', click: 2, share: 0, price: 100 },
  { id: 'shovel', name: 'Φτυάρι της Νεκρόπολης', lore: 'Rusted ironwork dragged up from the catacombs of the Old Necropolis.', click: 5, share: 0.01, price: 1000 },
  { id: 'pusher', name: 'Steak του Σερίφη', lore: 'Stake, not steak. Nobody corrects the Sheriff twice.', click: 12, share: 0.02, price: 20000 },
  { id: 'blower', name: 'Ο Φυσητήρας του Κακού Λύκου', lore: "He'll huff, and he'll puff, and he'll blow your snow away.", click: 30, share: 0.04, price: 400000 },
  { id: 'plow', name: 'Το Εκχιονιστικό του Πρίγκιπα', lore: 'Gangrel-built: mud and fur, claw marks down the doors. The Prince drives it in person, crown and all.', click: 80, share: 0.08, price: 8000000 },
  { id: 'nose', name: 'Η Μύτη του Πινπινδόριο', lore: 'Ο Γιάνκο λέει ότι καθαρίζει χιόνι πιο γρήγορα από ποτέ. Έδωσες τα παπούτσια σου γι\' αυτή.', click: 200, share: 0.11, price: 160000000 },
  { id: 'sickle', name: 'Το Δρεπάνι του Κρόνου', lore: 'Το έκλεψες από την Αίρεση. Ακόμα το ψάχνουν. Ψάχνουν πολύ, πολύ προσεκτικά.', click: 500, share: 0.14, price: 3200000000 },
  { id: 'calypso', name: 'Το Κύπελλο της Καλυψούς', lore: 'Κράτησε τον Οδυσσέα επτά χρόνια στο νησί της. Μια γουλιά, και το χιόνι ξεχνάει να πέσει.', click: 1300, share: 0.18, price: 64000000000 },
];

// Helpers (Cookie Clicker's buildings). Each one bought costs 15% more.
// Display names here are the defaults; the game window personalises some of
// them from /api/snow/flavor (your own ghouls and retainers, a random Tremere).
const HELPERS = [
  { id: 'ghoul', name: 'Ghoul with a Shovel', lore: 'Bound by blood, armed with a shovel, paid in Vitae.', rate: 0.1, base: 15 },
  { id: 'thinblood', name: 'Ο Retainer κολλάει ένσημα', lore: "Works the morning shift so you don't burn. Ένσημα: 0. Χιόνι: πολύ.", rate: 1, base: 100 },
  { id: 'warrens', name: 'Γιαννάκης & το Νεκρόπολη Crew', lore: 'The most iconic Nosferatu and his crew from the Old Necropolis. The snow goes down to the catacombs. So do the witnesses.', rate: 8, base: 1100 },
  { id: 'chantry', name: 'Tremere Thaw Ritual', lore: 'Blood Sorcery, applied to the pavement. The Chantry denies everything.', rate: 47, base: 12000 },
  { id: 'rabble', name: 'Το Κουτί των Χριστουγέννων', lore: 'It is the season: everything goes in the box. Especially the snow.', rate: 260, base: 130000 },
  { id: 'akindynos', name: 'Ο Ακίνδυνος Αλβανός φωτογραφίζει το χιόνι', lore: 'Φωτογραφίζει κάθε νιφάδα πριν λιώσει. Το χιόνι ποζάρει, κοκκινίζει και λιώνει από ντροπή.', rate: 600, base: 500000 },
  { id: 'fleet', name: '«Δώσε χιόνι σε έναν αδελφό»', lore: 'Άδμητος Καδμείος (just Άδμητος, he insists) puts an RFID chip and a camera on every flake. ΕΠΚΑ climbs to 12%.', rate: 1400, base: 1400000 },
  { id: 'ministry', name: 'Υπουργείο Μαζέματος Χιονιού (του Άδμητου)', lore: 'Ο Άδμητος ίδρυσε υπουργείο. Σαράντα υπάλληλοι, ένα φτυάρι και ένα έντυπο σε τρία αντίγραφα για κάθε νιφάδα.', rate: 3500, base: 6000000 },
  { id: 'elysium', name: 'myΑΑΔΕ: Αδήλωτο Χιόνι', lore: 'Your snow was not declared. Fine: all of it. Stored in the warehouse on Πειραιώς.', rate: 7800, base: 20000000 },
  { id: 'logistis', name: 'Αλέξανδρος Γιαννακόπουλος, Λογιστικά Γραφεία', lore: 'Σε βοηθάει να μετράς το χιόνι. Κάθε νιφάδα με απόδειξη.', rate: 18000, base: 85000000 },
  // Late helpers (user-picked 12-14, from the season's news, decrees and rumours).
  { id: 'metro', name: 'Γραμμή 4 του Μετρό', lore: 'They dug for ten years and found the catacombs. The snow goes down the tunnel. So does the schedule.', rate: 44000, base: 330000000 },
  { id: 'kronos', name: 'Η Αίρεση του Κρόνου', lore: 'Άλλαξαν το όνομά τους σε Αίρεση του Χιονιού. Η προφητεία πλέον λέει ένα πράγμα: φτυάρι.', rate: 110000, base: 1300000000 },
  { id: 'kotes', name: 'Οι Κότες', lore: 'Κοτέεεες! An army of chickens pecking the snow away. Brave? No. Effective? Very.', rate: 260000, base: 5100000000 },
  { id: 'mages', name: 'Οι Μάγοι μαζεύουν χιόνι', lore: 'Ένα ξόρκι και το χιόνι γίνεται περιστέρια. Το Paradox έρχεται αργότερα, με τόκο.', rate: 650000, base: 20000000000 },
  { id: 'kassifoni', name: 'Κασσιφώνη Καληφώνη', lore: 'Ξανθιά, πανέμορφη, Hecata. Οι νεκροί της φτυαρίζουν το χιόνι και κανείς τους δεν παραπονιέται. Δεν μπορούν.', rate: 1000000, base: 42000000000 },
  { id: 'kallikantzaroi', name: 'Καλικάντζαροι του Death Disco', lore: 'Straight from the 58th Goblin Party: they stopped sawing the world tree and started sawing the snow.', rate: 1600000, base: 75000000000 },
  { id: 'therian', name: 'Οι Θηριάνθρωποι μαζεύουν χιόνι', lore: 'Μισοί άνθρωποι, μισοί θηρία, φτυαρίζουν και με τις δύο μορφές. Με τη μία τρώνε και το φτυάρι.', rate: 4000000, base: 300000000000 },
  { id: 'rumors', name: 'Οι Κουτσομπόλες των Rumors', lore: 'Μαγκιά μόνο με φήμες. Takes so hot the snow melts on contact. Nobody knows who posted them.', rate: 10000000, base: 1000000000000 },
  { id: 'alter', name: 'Το Alter Επιστρέφει', lore: 'Κανάλι 5 is back after 13 years: live from every street, 24/7. So much hot air the snow gives up.', rate: 65000000, base: 14000000000000 },
  { id: 'nekropoli', name: 'Η Αποστολή στη Νεκρόπολη', lore: 'Badly planned and disorganised, everyone agrees. Somehow the snow is gone anyway.', rate: 430000000, base: 170000000000000 },
  { id: 'hades', name: 'Ο Άδης & οι Λυκάνθρωποι', lore: 'Ο Άδης άνοιξε τις πύλες: οι λυκάνθρωποι κατεβάζουν το χιόνι στον Κάτω Κόσμο. Ο Κέρβερος γλείφει ό,τι μένει.', rate: 1100000000, base: 600000000000000 },
  // Η Τριανδρία split in three (user 12-15); id 'triandria' kept for Ιωάννης so owned helpers and upgrades survive.
  { id: 'triandria', name: 'Ο Ιωάννης ο Αρχαίος', lore: 'Ο Nosferatu της Τριανδρίας. Φτυαρίζει από τους υπονόμους προς τα πάνω. Το χιόνι εξαφανίζεται. Κανείς δεν τον είδε.', rate: 2900000000, base: 2100000000000000 },
  { id: 'grigorios', name: 'Ο Γρηγόριος ο Αρχαίος', lore: 'Ο Lasombra της Τριανδρίας. Οι σκιές του μαζεύουν το χιόνι. Το πού το πάνε, καλύτερα να μη ρωτήσεις.', rate: 4200000000, base: 3400000000000000 },
  { id: 'vasileios', name: 'Ο Βασίλειος ο Αρχαίος', lore: 'Ο Malkavian της Τριανδρίας. Ξέρει πότε θα σταματήσει το χιόνι. Το ξέρει από το 1453.', rate: 5600000000, base: 4800000000000000 },
  { id: 'sanatorio', name: 'Το Σανατόριο της Πάρνηθας', lore: 'Το εγκαταλειμμένο Σανατόριο ξανάνοιξε. Οι ασθενείς φτυαρίζουν όλη νύχτα. Τη μέρα δεν τους έχει δει κανείς.', rate: 7500000000, base: 7000000000000000 },
  { id: 'bloodhunt', name: 'Blood Hunt στο Χιόνι', lore: 'The Prince declares a Blood Hunt on the snow itself. Every Kindred in Athens must now shovel, by law.', rate: 21000000000, base: 26000000000000000 },
  { id: 'sun', name: 'Ο Ήλιος (ναι, αυτός)', lore: 'Final Death for the snow. And for you, if you look at it. Bought at your own risk.', rate: 150000000000, base: 310000000000000000 },
];
const HELPER_IDS = new Set(HELPERS.map((x) => x.id));
const GROWTH = 1.15;

// Helper upgrades (Cookie Clicker's): owning UPGRADE_AT[k] of a helper unlocks
// a one-time buy that doubles that helper. Price = its base x UPGRADE_PRICE_X[k].
const UPGRADE_AT = [10, 25, 50, 100, 150, 200, 300];
const UPGRADE_PRICE_X = [20, 100, 1000, 1e4, 1e5, 1e6, 1e7];
const UPGRADE_NAMES = {
  kassifoni: ['Οικογενειακός Τάφος', 'Φαντάσματα με Φτυάρια', 'Η Τυχερή Ξανθιά Μπούκλα', 'Κυριακάτικο Τραπέζι των Hecata', 'Ψυχές σε Υπερωρία', 'Η Οικογένεια Εγκρίνει', 'Βασίλισσα των Νεκρών'],
  akindynos: ['Φακός Ζουμ', 'Τρίποδο στο Χιόνι', 'Φλας που Λιώνει', 'Έκθεση στο Γκάζι', 'Ημερολόγιο 2027 με Νιφάδες', 'Drone Λήψεις', 'Retrospective στο Μπενάκη'],
  ministry: ['Γενικός Γραμματέας Χιονιού', 'Έντυπο σε Τρία Αντίγραφα', 'Σφραγίδα Νιφάδας', 'Ψηφιακή Νιφάδα (gov.gr)', 'Υφυπουργός Λάσπης', 'Επιτροπή Ελέγχου Επιτροπών', 'Ο Άδμητος Υπουργός Επικρατείας'],
  logistis: ['Αριθμομηχανή με Χαρτάκι', 'Excel με Μακροεντολές', 'Ισολογισμός Χιονιού', 'Απόσβεση Φτυαριών', 'Εμπρόθεσμη Δήλωση', 'Επιστροφή Φόρου (Θαύμα)', 'Ο Λογιστής των Kindred'],
  kronos: ['Νέο Λογότυπο (με Νιφάδα)', 'Κυριακάτικη Λειτουργία Φτυαριού', 'Ιερό Αλάτι', 'Η Μεγάλη Προφητεία', 'Δεν Κοιμούνται Πια', 'Τρώνε τους Χιονάνθρωπους', 'Το Χιόνι Απαντάει'],
  mages: ['Ραβδί από Σκουπόξυλο', 'Βιβλίο Ξορκιών (Β΄ Έκδοση)', 'Περιστέρια αντί για Χιόνι', 'Λιγότερο Paradox', 'Η Παράδοση Συμφωνεί', 'Το Κρυφό Τάγμα', 'Πύργος στο Λυκαβηττό'],
  therian: ['Γούνα για τον Χειμώνα', 'Νύχια Φτυάρια', 'Πανσέληνος Υπερωρίες', 'Θηρίο που Συνεργάζεται', 'Αγέλη με ΑΦΜ', 'Μορφή Εκχιονιστικού', 'Ο Βασιλιάς των Θηρίων'],
  hades: ['Ο Κέρβερος Βοηθάει', 'Οβολός στη Βάρκα', 'Ρόδι για Όλους', 'Αγέλη της Νέας Σελήνης', 'Ο Χάρος Παίρνει Βάρδια', 'Ο Ασφόδελος Λιβάδι', 'Ο Άδης Γελάει'],
  sanatorio: ['Νυχτερινή Βάρδια', 'Καθαρά Σεντόνια', 'Ο Γιατρός που Δεν Φεύγει', 'Πτέρυγα Β (Κλειστή)', 'Φωνές στον Διάδρομο', 'Ασθενείς χωρίς Σκιά', 'Το Σανατόριο Δεν Κλείνει Ποτέ'],
  ghoul: ['Χρυσό Φτυάρι', 'Ghoul Union Contract', 'Vitae Bonus', 'Ghouls of the Month', 'Ghoul Συνδικαλιστής', 'Αιματική Σύνταξη', 'Ghoul of the Year'],
  thinblood: ['Ένσημα, Επιτέλους', 'Δώρο Χριστουγέννων', 'Αντηλιακό SPF 1000', 'Δελτίο Παροχής x2', '13ος Μισθός', 'Νυχτερινό Επίδομα', 'Μονιμοποίηση'],
  warrens: ['Χάρτης της Νεκρόπολης', 'Ποντίκια-Βοηθοί', 'Αποχέτευση Express', 'Ο Γιαννάκης Παίρνει Προαγωγή', 'Νέα Αποχέτευση Αθηνών', 'Ο Γιαννάκης Παίρνει Βοηθό', 'Πρόεδρος Nosferatu'],
  chantry: ['Pyramid Scheme', 'Thaumaturgy Online Course', 'Ζεστό Αίμα σε Θερμός', 'Ο Regent Εγκρίνει', 'Θερμοσίφωνας Τελετουργίας', 'Ο Ζαχαρίας Επικυρώνει', 'Pyramid Scheme Level 2'],
  rabble: ['Μεγαλύτερο Κουτί', 'Κουτί μέσα σε Κουτί', 'Black Friday Κουτιά', 'Το Κουτί της Πανδώρας', 'Κουτί XXL', 'Πλαστικό με Φυσαλίδες', 'Το Κουτί στο Χρηματιστήριο'],
  fleet: ['Κάμερες με Θερμική', 'RFID σε Κάθε Νιφάδα', 'ΕΠΚΑ 15%', 'Αυτοδυναμία', 'ΕΠΚΑ 20%', 'Lego Κάμερες των 700€', 'Η Νάξος Γίνεται Κάπιτολ'],
  elysium: ['Πόθεν Έσχες Χιονιού', 'Ηλεκτρονικό Τιμολόγιο', 'POS στο Φτυάρι', 'Το Περιουσιολόγιο', 'Πρόστιμο Χιονιού', 'Κατάσχεση στην Πειραιώς', 'Ο Έλεγχος Συνεχίζεται'],
  metro: ['Τυφλοπόντικας ΤΒΜ', 'Ευρήματα στις Κατακόμβες', 'Αρχαιολόγοι στο Διάλειμμα', 'Παράταση Έργου', 'Στάση «Νεκρόπολη»', 'Εγκαίνια (Κάποτε)', 'Το Μετρό Τελείωσε (Ψέματα)'],
  kotes: ['Περισσότερες Κότες', 'Κότες με Κασκόλ', 'Κοτέεεες!', 'Κότες με Τσαμπουκά', 'Ο Πετεινός Αρχηγός', 'Κότες της Αυλής', 'Είστε Κότες (και το Ξέρετε)'],
  kallikantzaroi: ['Πριόνι του Δέντρου', 'Λουκουμάδες για Δωροδοκία', 'DJ Set της Billie Kark', 'Το 59ο Πάρτι', 'Δωδεκαήμερο Non-Stop', 'Τα Φώτα του Death Disco', 'Ούτε τα Φώτα δεν τους Διώχνουν'],
  rumors: ['Anonymous Posting', 'Etiquette στον Κάδο', 'Μαγκιά Μόνο με Φήμες', 'Ορθογραφικά Δωρεάν', 'Β΄ Πληθυντικός με -ε', 'Τα Βλέπω', 'Κάποιος Τα Είπε'],
  alter: ['Κανάλι 5 HD', 'Breaking News 24/7', 'Ρεπορτάζ από την Πάρνηθα', 'Πάνελ με 9 Παράθυρα', 'Ο Καιρός με Κάμερα', 'Ρεκόρ Τηλεθέασης', '13 Χρόνια Αναμονής'],
  nekropoli: ['Χάρτης (Λάθος)', 'Φακοί με Μπαταρίες', 'Σχέδιο (Περίπου)', 'Αποστολή v2', 'Επιζώντες!', 'Ο Keeper Κρατάει Αγωνία', 'Το Wipe Σταμάτησε'],
  triandria: ['Χάρτης των Υπονόμων', 'Φτυάρι από Κόκαλο', 'Ο Βασιλιάς των Αρουραίων', 'Κανείς δεν Κοιτάει Κάτω', 'Το Δίκτυο των Nosferatu', 'Χιλιετίες στο Σκοτάδι', 'Ο Αρχαίος των Υπονόμων'],
  grigorios: ['Σκιά με Φτυάρι', 'Το Βάθος (Abyss) Βοηθάει', 'Μαύρα Πλοκάμια', 'Δεν Ρίχνει Είδωλο', 'Το Κόλπο του Φεγγαριού', 'Ο Σκοτεινός Θρόνος', 'Ο Αρχαίος των Σκιών'],
  vasileios: ['Η Φωνή που Ψιθυρίζει', 'Προφητεία στο Ψυγείο', 'Ο Λαβύρινθος του Νου', 'Το Ημερολόγιο του 1453', 'Ξέρει Τι Σκέφτεσαι', 'Το Δίκτυο των Malkavian', 'Ο Αρχαίος της Τρέλας'],
  bloodhunt: ['Κήρυξη από τον Πρίγκιπα', 'Ο Σερίφης Συντονίζει', 'Αμοιβή ανά Νιφάδα', 'Όλη η Αυλή στο Κυνήγι', 'Η Νύχτα των Μακριών Φτυαριών', 'Ο Σερίφης δεν Κοιμάται', 'Τελεσίγραφο στον Χειμώνα'],
  sun: ['Γυαλιά Ηλίου', 'Αντηλιακό για Kindred (δεν Δουλεύει)', 'Ανατολή στις 7:42', 'Θερινή Ώρα', 'Καύσωνας Αυγούστου', 'Τελικός Θάνατος του Χιονιού', 'Ναι, Αυτός'],
};
const UPGRADES = HELPERS.flatMap((h) => UPGRADE_AT.map((at, k) => ({
  id: `${h.id}:${k}`, helper: h.id, at, price: h.base * UPGRADE_PRICE_X[k], name: UPGRADE_NAMES[h.id][k],
})));
const UPGRADE_BY_ID = new Map(UPGRADES.map((u) => [u.id, u]));

const MAX_CPS = 20;             // clicks per second a report may claim (auto-clickers are capped, not banned)
const CLICK_WINDOW_SECS = 10;   // a click report can't claim more time than this
const FIRST_CLICK_SECS = 3;
const OFFLINE_CAP_SECS = 8 * 3600;
const GOLDEN_COOLDOWN_SECS = 30; // shared by golden and red (Hunter) flakes

// Golden snowflake buffs. `lucky` is instant snow (no timer); kept here for its name.
const BUFFS = {
  lucky: { name: 'Δώρο', secs: 0, prod: 1, click: 1 },
  frenzy: { name: 'Frenzy', secs: 60, prod: 7, click: 1 },
  rush: { name: 'Blood Rush', secs: 12, prod: 1, click: 50 },
};
const LUCKY_SECS = 15 * 60;     // Δώρο pays this much production at once (25 min with the lucky_big perk)
const luckySecs = (s) => (hasPerk(s, 'lucky_big') ? 25 * 60 : LUCKY_SECS);
const buffProd = (s, kind) => (kind === 'frenzy' && hasPerk(s, 'frenzy_10') ? 10 : BUFFS[kind]?.prod || 1);
const LUCKY_MIN = 13;
const STARTER_GIFT = 15;        // the very first catch: enough for a first ghoul

// Hunter (red) flake: a coin flip between an hour of production and the Sheriff's tithe.
const HUNTER_WIN_SECS = 3600;
const HUNTER_WIN_MIN = 500;
const HUNTER_TITHE = 0.1;

// Hunger: every click feeds it, it drains over time; at HUNGER_MAX the Beast
// takes over for BEAST_SECS: clicks x BEAST_CLICK, helpers flee (no production).
const HUNGER_PER_CLICK = 0.05;
const HUNGER_DECAY = 0.25;      // per second
const HUNGER_MAX = 5;
const BEAST_SECS = 15;
const BEAST_CLICK = 3;

const BREACH_HALT_SECS = 30;    // a failed Masquerade Breach: helpers hide this long

// Diablerie (prestige): levels = floor(cbrt(season total / PRESTIGE_UNIT)); each
// level is +PRESTIGE_BONUS to everything, forever. Achievements add ACH_BONUS each.
// History: square root + 2% (too strong, ~+500% on day 7), then 12-14 cube root
// of total/1e8 + 1% (players: "flat", +1% for losing everything), now (12-15)
// cube root of total/1e7 + 3%: level 1 at 10M, 2 at 80M, 3 at 270M, 5 at 1.25B,
// 10 at 10B, 46 at 1T (+138%). repairPotency moves old saves onto this rule.
// Every level gained is also a point of `blood` to spend on PERKS.
const PRESTIGE_UNIT = 1e7;
const PRESTIGE_BONUS = 0.03;
const POTENCY_RULE = 3; // stats.bp_v: saves already on the current rule
const PERKS = [
  { id: 'spade_start', name: 'Κληρονομιά: Hecata Spade', desc: 'Every run starts with the Hecata Spade.', cost: 3 },
  { id: 'shovel_start', name: 'Κληρονομιά: Φτυάρι της Νεκρόπολης', desc: 'Every run starts with the Necropolis shovel.', cost: 10, needs: 'spade_start' },
  { id: 'golden_more', name: 'Μάτι για Χρυσό', desc: 'Golden snowflakes come 15% more often.', cost: 8 },
  { id: 'buff_longer', name: 'Αίμα που Βράζει', desc: 'Frenzy and Blood Rush last 25% longer.', cost: 12 },
  { id: 'idle_12h', name: 'Βαθύς Λήθαργος', desc: 'Helpers work up to 12 hours while you are away, not 8.', cost: 15 },
  { id: 'keep_helpers', name: 'Πιστοί Ghouls', desc: 'Keep 5% of every helper through Diablerie.', cost: 25 },
  // 12-17 batch (user picked all, "big prices"). Priced on the live saves of 17 Dec: the median
  // player who had drunk held 1,855 blood (1 to 699,449); all ten together ~10x that median.
  { id: 'breach_cover', name: 'Κάλυψη της Μασκαράδας', desc: 'A failed Breach hides your helpers for 10 s, not 30.', cost: 500 },
  { id: 'lucky_big', name: 'Μεγάλο Δώρο', desc: 'A Δώρο pays 25 minutes of production, not 15.', cost: 1000 },
  { id: 'sheriff_luck', name: 'Ο Σερίφης σε Συμπαθεί', desc: 'The red snowflake pays out 65% of the time, not 50%.', cost: 1000 },
  { id: 'helper_cheap', name: 'Ghouls σε Έκπτωση', desc: 'Helpers cost 10% less.', cost: 1500 },
  { id: 'beast_tame', name: 'Εξημερωμένο Θηρίο', desc: 'Helpers keep working while the Beast is out.', cost: 1500 },
  { id: 'frenzy_10', name: 'Frenzy x10', desc: 'Frenzy multiplies production by 10, not 7.', cost: 2000 },
  { id: 'steak_start', name: 'Κληρονομιά: Steak του Σερίφη', desc: "Every run starts with the Sheriff's stake.", cost: 2000, needs: 'shovel_start' },
  { id: 'upgrade_cheap', name: 'Συμβόλαιο Αίματος', desc: 'Helper upgrades cost half.', cost: 2500 },
  { id: 'idle_24h', name: 'Ύπνος των Αρχαίων', desc: 'Helpers work up to 24 hours while you are away.', cost: 3000, needs: 'idle_12h' },
  { id: 'keep_helpers_2', name: 'Πιστοί Ghouls II', desc: 'Keep 15% of every helper through Diablerie, not 5%.', cost: 4000, needs: 'keep_helpers' },
  // 12-21 batch: the late Blood Bond. Priced above the 12-17 ones (the richest perk there was 4,000).
  { id: 'hunger_calm', name: 'Ήρεμο Θηρίο', desc: 'Clicking feeds the Hunger 30% slower.', cost: 2500 },
  { id: 'blower_start', name: 'Κληρονομιά: Φυσητήρας του Κακού Λύκου', desc: 'Every run starts with the Big Bad Wolf\'s blower.', cost: 8000, needs: 'steak_start' },
  { id: 'idle_48h', name: 'Ύπνος των Μεσαιωνικών', desc: 'Helpers work up to 48 hours while you are away.', cost: 8000, needs: 'idle_24h' },
  { id: 'keep_helpers_3', name: 'Πιστοί Ghouls III', desc: 'Keep 30% of every helper through Diablerie, not 15%.', cost: 12000, needs: 'keep_helpers_2' },
  { id: 'keep_upgrades', name: 'Κληρονομιά: Αναβαθμίσεις', desc: 'Keep the first two upgrades of every helper through Diablerie.', cost: 15000 },
  // bought again and again: x1.10 to everything per rank (multiplied, so it still matters at
  // Blood Potency 700,000, where one more level would not); each rank costs double the last
  { id: 'deep_blood', name: 'Βαθύτερο Αίμα', desc: 'Every rank: everything x1.10. Each rank costs double the last.', cost: 1000, repeat: true },
];
const PERK_BY_ID = new Map(PERKS.map((x) => [x.id, x]));
// the badge perks_all keeps its 12-14 goal: the 12-17 batch did not move it
const FIRST_PERKS = ['spade_start', 'shovel_start', 'golden_more', 'buff_longer', 'idle_12h', 'keep_helpers'];
const hasPerk = (s, id) => !!s.perks?.includes(id);
const perkRank = (s, id) => (Array.isArray(s.perks) ? s.perks.filter((x) => x === id).length : 0);
// what the next buy of a perk costs: a repeat perk doubles with each rank
const perkCost = (s, perk) => perk.cost * (perk.repeat ? 2 ** perkRank(s, perk.id) : 1);
const DEEP_MULT = 1.1;
const offlineCap = (s) => (hasPerk(s, 'idle_48h') ? 48 : hasPerk(s, 'idle_24h') ? 24 : hasPerk(s, 'idle_12h') ? 12 : 8) * 3600;
const startTool = (s) => (hasPerk(s, 'blower_start') ? 4 : hasPerk(s, 'steak_start') ? 3 : hasPerk(s, 'shovel_start') ? 2 : hasPerk(s, 'spade_start') ? 1 : 0);
const keepShare = (s) => (hasPerk(s, 'keep_helpers_3') ? 0.3 : hasPerk(s, 'keep_helpers_2') ? 0.15 : hasPerk(s, 'keep_helpers') ? 0.05 : 0);
const hungerPerClick = (s) => HUNGER_PER_CLICK * (hasPerk(s, 'hunger_calm') ? 0.7 : 1);
// the upgrades a Diablerie leaves you: the first two of each helper (ids 'helper:0', 'helper:1')
const keptUpgrades = (s) => (hasPerk(s, 'keep_upgrades') ? s.upgrades.filter((id) => /:[01]$/.test(id)) : []);
const breachHaltSecs = (s) => (hasPerk(s, 'breach_cover') ? 10 : BREACH_HALT_SECS);
const ACH_BONUS = 0.01;

// Live events the admin starts from Admin > Snow (app_settings snow_live,
// { id, kind, from_ms, until_ms }): one at a time, at most LIVE_MAX_MIN long.
const LIVE = {
  storm: { name: 'Χιονοθύελλα', desc: 'Every helper works double.' },
  golden_rain: { name: 'Χρυσή Βροχή', desc: 'Golden snowflakes every few seconds; smaller Δώρα.' },
  goblins: { name: 'Κυνήγι Καλικαντζάρων', desc: 'Goblins run across the site: catch them for snow.' },
};
const LIVE_MAX_MIN = 180;
const STORM_MULT = 2;
const RAIN_COOLDOWN_SECS = 6;     // golden cooldown during Χρυσή Βροχή (30 otherwise)
const RAIN_LUCKY_SHARE = 0.25;    // ...and a Δώρο pays a quarter
const GOBLIN_CAP = 15;            // catches per player per hunt
const GOBLIN_GAP_MS = 4000;       // at most one catch per this long
const GOBLIN_SECS = 120;          // a catch = this much production (at least GOBLIN_MIN)
const GOBLIN_MIN = 200;
const liveActive = (live, kind, t) => !!live && live.kind === kind && t >= live.from_ms && t < live.until_ms;
function parseLive(raw) {
  const o = parseJson(raw, null);
  return o && LIVE[o.kind] && Number.isFinite(o.from_ms) && Number.isFinite(o.until_ms) ? o : null;
}

// The Helpers' strike (app_settings snow_strike, { id, open_ms, from_ms, until_ms }): from open_ms
// players can join the union (dues = STRIKE_DUES_SHARE of the balance, once); from from_ms to
// until_ms every helper works only STRIKE_TIERS' pay share, set by how many of the playing
// characters joined. Clicks are untouched (perClick has its own share of perSec, not of factorAt).
// After until_ms each member takes the dues back, plus the union's share of them on top.
const STRIKE_DUES_SHARE = 0.1;
const STRIKE_DUES_MIN = 100;
const STRIKE_TIERS = [{ share: 0.25, pay: 0.1 }, { share: 0.5, pay: 0.25 }, { share: 0.75, pay: 0.5 }];
const strikePay = (share) => STRIKE_TIERS.reduce((pay, t) => (share >= t.share ? t.pay : pay), 0);
const strikeActive = (strike, t) => !!strike && t >= strike.from_ms && t < strike.until_ms;
// close_ms (optional, at or after until_ms): when the weekend's games close (the Ηλύσιο); absent = with the strike.
function parseStrike(raw) {
  const o = parseJson(raw, null);
  if (!(o && o.id && [o.open_ms, o.from_ms, o.until_ms].every(Number.isFinite) && o.open_ms < o.from_ms && o.from_ms < o.until_ms)) return null;
  return { ...o, close_ms: Number.isFinite(o.close_ms) && o.close_ms >= o.until_ms ? o.close_ms : o.until_ms };
}
// What a member gets back after the strike: the dues and the union's share of them again.
const strikeRefund = (paid, share) => Math.floor(paid * (1 + share));

const EVENT_DAYS = ['12-24', '12-31']; // Christmas Eve, New Year's Eve: production x EVENT_MULT
const EVENT_MULT = 2;
const ADVENT_SECS = 30 * 60;    // an advent present = this much production (at least ADVENT_MIN)
const ADVENT_MIN = 100;

// Gifts: at most GIFT_MAX_SHARE of your snow, once per GIFT_COOLDOWN_SECS; ΑΑΔΕ
// keeps GIFT_TAX. Gifted snow is spendable but never counts toward the board.
const GIFT_MAX_SHARE = 0.1;
const GIFT_MIN = 100;
const GIFT_TAX = 0.1;
const GIFT_COOLDOWN_SECS = 3600;

const toolAt = (tier) => TOOLS[Math.max(0, Math.min(TOOLS.length - 1, Number(tier) || 0))];
const nextToolPrice = (tier) => (TOOLS[Number(tier) + 1] ? TOOLS[Number(tier) + 1].price : null);

function parseJson(raw, fallback) {
  if (raw == null || raw === '') return fallback;
  if (typeof raw !== 'string') return raw;
  try { return JSON.parse(raw); } catch { return fallback; }
}

function parseHelpers(raw) {
  const obj = parseJson(raw, {});
  const out = {};
  for (const h of HELPERS) out[h.id] = Math.max(0, Math.floor(Number(obj?.[h.id]) || 0));
  return out;
}
const parseList = (raw) => { const a = parseJson(raw, []); return Array.isArray(a) ? a.filter((x) => typeof x === 'string') : []; };
const parseStats = (raw) => { const o = parseJson(raw, {}); return o && typeof o === 'object' && !Array.isArray(o) ? o : {}; };
const stat = (s, k) => Number(s.stats?.[k]) || 0;
const bump = (s, k, by = 1) => { s.stats[k] = stat(s, k) + by; };

// The grass save lives in stats: grass (ever touched, the board), grass_spent, grass_tool, grass_h
// (helpers owned), grass_ms (settled up to), grass_clicks, grass_play_s.
const grassOwned = (s, id) => Number(s.stats.grass_h?.[id]) || 0;
const grassPrice = (s, h) => Math.ceil(h.price * GROWTH ** grassOwned(s, h.id));
const grassRate = (s) => GRASS_HELPERS.reduce((a, h) => a + h.rate * grassOwned(s, h.id), 0);
const grassTouch = (s) => GRASS_TOOLS[stat(s, 'grass_tool')].per + Math.floor(grassRate(s) * GRASS_TOUCH_SHARE);
// Adds what the helpers cut since the last settle.
function growGrass(s, nowMs) {
  const since = stat(s, 'grass_ms');
  if (since && nowMs > since) bump(s, 'grass', grassRate(s) * (nowMs - since) / 1000);
  s.stats.grass_ms = Math.max(since, nowMs);
}

// `s` (optional): the save, for the helper_cheap perk
const helperPrice = (id, owned, s = null) => {
  const h = HELPERS.find((x) => x.id === id);
  return h ? Math.ceil(h.base * GROWTH ** (Number(owned) || 0) * (s && hasPerk(s, 'helper_cheap') ? 0.9 : 1)) : null;
};
// The price of buying `n` in one go: each copy rounded on its own, so n = 1 is helperPrice exactly.
const BUY_COUNTS = [1, 10, 20, 50, 100];
const helperPriceN = (id, owned, n, s = null) => {
  let sum = 0;
  for (let k = 0; k < n; k++) sum += helperPrice(id, (Number(owned) || 0) + k, s);
  return sum;
};
const upgradePrice = (s, u) => (hasPerk(s, 'upgrade_cheap') ? Math.ceil(u.price / 2) : u.price);

// +1e-9: cbrt(27) is 3.0000000000000004 but cbrt(64e8 / 1e8) can land a hair under 4
const prestigeFor = (total) => Math.floor(Math.cbrt(Math.max(0, Number(total) || 0) / PRESTIGE_UNIT) + 1e-9);
const prestigeNeed = (level) => level ** 3 * PRESTIGE_UNIT;
// One-time move of a save made under an older rule. Level L under the 1e8 rule
// took at least L^3 * 1e8 snow: give the level that much snow is worth now, never
// more than the season total allows, never less than they had; the extra levels
// come with their blood. Returns the levels added.
function repairPotency(s) {
  if (stat(s, 'bp_v') >= POTENCY_RULE) return 0;
  s.stats.bp_v = POTENCY_RULE;
  const had = Number(s.prestige) || 0;
  if (!had) return 0;
  const worth = Math.min(prestigeFor(had ** 3 * 1e8), prestigeFor(s.total));
  const next = Math.max(had, worth);
  s.prestige = next;
  s.blood = (Number(s.blood) || 0) + (next - had);
  return next - had;
}
// Secret badges never touch the +1%-per-badge bonus: each one adds a level's
// worth (PRESTIGE_BONUS) to the Diablerie bonus instead (user rule 12-14).
const secretCount = (s) => (s.achievements || []).filter((id) => SECRET_IDS.has(id)).length;
const bloodBonus = (s) => PRESTIGE_BONUS * ((Number(s.prestige) || 0) + secretCount(s));
// giftBonus: the Touchstones' Christmas gifts (services/snowMarket.js), from the market's close (stats.tgift_on) to the season's end
const giftBonus = (s) => (s.stats?.tgift_on ? Number(s.stats.tgift) || 0 : 0);
const mult = (s) => (1 + bloodBonus(s)) * (1 + ACH_BONUS * ((s.achievements?.length || 0) - secretCount(s))) * DEEP_MULT ** perkRank(s, 'deep_blood') * (1 + giftBonus(s));
const helperMult = (id, upgrades) => 2 ** UPGRADE_AT.filter((_, k) => upgrades?.includes(`${id}:${k}`)).length;

// Snow per second from helpers, with upgrades, achievements and Diablerie; no
// timed effects (those are in factorAt).
const perSec = (s) => mult(s) * HELPERS.reduce((sum, h) => sum + h.rate * (s.helpers[h.id] || 0) * helperMult(h.id, s.upgrades), 0);

const buffActive = (s, nowMs) => (s.buff && BUFFS[s.buff]?.secs && Number(s.buff_until_ms) > nowMs ? s.buff : null);
const beastActive = (s, nowMs) => Number(s.beast_until_ms) > nowMs;
const halted = (s, nowMs) => Number(s.halt_until_ms) > nowMs;

// Snow per click right now: the tool (and its share of production), times
// Blood Rush and the Beast.
function perClick(s, nowMs) {
  const t = toolAt(s.tool);
  const buff = buffActive(s, nowMs);
  return (t.click * mult(s) + t.share * perSec(s)) * (buff ? BUFFS[buff].click : 1) * (beastActive(s, nowMs) ? BEAST_CLICK : 1);
}

// Date parts on the LARP's clock (Athens), for event days and advent.
function athens(ms) {
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Europe/Athens', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
  }).formatToParts(new Date(ms)).map((x) => [x.type, x.value]));
  const intoDay = ((Number(p.hour) * 60 + Number(p.minute)) * 60 + Number(p.second)) * 1000 + (ms % 1000);
  return { date: `${p.year}-${p.month}-${p.day}`, md: `${p.month}-${p.day}`, month: Number(p.month), day: Number(p.day), hour: Number(p.hour), dayStart: ms - intoDay };
}
const eventDay = (nowMs) => EVENT_DAYS.includes(athens(nowMs).md);

// 25 December only (user 12-22): the snow game is closed, go touch some grass. Players collect
// grass (stats.grass) and every snow route but that one is shut (routes/snow.js `closed`). Both ends
// sit at 00:05, so a Κάλαντα song started just before midnight on the 24th can still finish.
// SNOW_GRASS=true shows it on any day (a local look), =false never (tests/setup/env.js).
const GRASS_DAY = '12-25';
// What the grass buys (user 12-22): blades per touch, bought in order. The front has one icon per id.
const GRASS_TOOLS = [
  { id: 'hand', name: 'Bare Hands', per: 1, price: 0 },
  { id: 'scissors', name: 'Nail Scissors', per: 2, price: 50 },
  { id: 'shears', name: "The Sheriff's Shears", per: 5, price: 400 },
  { id: 'scythe', name: "The Hecata's Good Scythe", per: 15, price: 3000 },
  { id: 'goat', name: 'A Goat from Parnitha', per: 50, price: 20000 },
  { id: 'mower', name: "The Prince's Lawnmower", per: 200, price: 150000 },
];
// Helpers graze on their own, window open or not, and all day long: no away cap, it is one day.
const GRASS_HELPERS = [
  { id: 'rabbit', name: 'A Very Hungry Rabbit', lore: 'Animalism 1. It was already hungry.', rate: 0.5, price: 25 },
  { id: 'ghoul', name: 'A Ghoul with a Rake', lore: 'Christmas Day, double pay. Double of zero.', rate: 3, price: 250 },
  { id: 'sheep', name: 'Sheep on the Acropolis', lore: 'The Ministry of Culture has questions.', rate: 15, price: 2500 },
  { id: 'gangrel', name: 'A Gangrel, Grazing', lore: 'Says it is a Protean thing. Nobody asked.', rate: 80, price: 20000 },
  { id: 'robot', name: 'A Robot Mower with Fangs', lore: 'Tremere firmware. Do not update it.', rate: 400, price: 150000 },
  { id: 'garden', name: 'The National Garden, Unsupervised', lore: 'The turtles are in charge now.', rate: 2500, price: 1200000 },
];
const GRASS_TOUCH_SHARE = 0.02; // a touch also takes 2% of what the helpers cut in a second
const grassDay = (nowMs) => athens(nowMs - 5 * 60e3).md === GRASS_DAY;
const grassNow = (nowMs = Date.now()) => (process.env.SNOW_GRASS ? process.env.SNOW_GRASS === 'true' : grassDay(nowMs));

// How production is scaled at an instant: 0 while helpers are stopped, x7 in a
// Frenzy, x2 on an event day.
function factorAt(s, t, eventFrom, live = null, strike = null) {
  if (Number(s.halt_until_ms) > t) return 0;
  let f = 1;
  if (strikeActive(strike, t)) f *= strike.pay;
  if (liveActive(live, 'storm', t)) f *= STORM_MULT;
  if (s.buff && BUFFS[s.buff]?.secs && Number(s.buff_until_ms) > t) f *= buffProd(s, s.buff);
  if (eventFrom != null && t >= eventFrom) f *= EVENT_MULT;
  return f;
}

// Production since the last settle: capped at OFFLINE_CAP_SECS, integrated
// piecewise over Frenzy, stopped helpers and an event day. (An event day only
// counts when it is today: being away across one is not paid double.)
function produced(s, nowMs, live = null, strike = null) {
  const from = s.tick_ms == null ? nowMs : Math.min(nowMs, Math.max(Number(s.tick_ms), nowMs - offlineCap(s) * 1000));
  const secs = Math.max(0, (nowMs - from) / 1000);
  const rate = perSec(s);
  if (!secs || !rate) return { secs, amount: 0 };
  const eventFrom = eventDay(nowMs) ? athens(nowMs).dayStart : null;
  const storm = live?.kind === 'storm' ? [live.from_ms, live.until_ms] : [];
  const cuts = [from, nowMs, Number(s.buff_until_ms), Number(s.halt_until_ms), eventFrom, ...storm, strike?.from_ms, strike?.until_ms]
    .filter((t) => Number.isFinite(t) && t >= from && t <= nowMs)
    .sort((a, b) => a - b);
  let amount = 0;
  for (let i = 0; i + 1 < cuts.length; i++) {
    const a = cuts[i], b = cuts[i + 1];
    if (b > a) amount += rate * factorAt(s, (a + b) / 2, eventFrom, live, strike) * ((b - a) / 1000);
  }
  return { secs, amount };
}

// How many clicks a report may claim, given the server's time since the last one.
function allowedClicks(count, lastClickMs, nowMs) {
  const secs = lastClickMs == null ? FIRST_CLICK_SECS : Math.min(CLICK_WINDOW_SECS, Math.max(0, (nowMs - Number(lastClickMs)) / 1000));
  const asked = Math.floor(Number(count));
  return Number.isFinite(asked) && asked > 0 ? Math.min(asked, Math.floor(secs * MAX_CPS)) : 0;
}

const hungerNow = (s, nowMs) => (beastActive(s, nowMs) ? 0
  : Math.max(0, (Number(s.hunger) || 0) - HUNGER_DECAY * Math.max(0, nowMs - (Number(s.hunger_ms) || nowMs)) / 1000));

// Clicks feed the Hunger; at HUNGER_MAX the Beast wakes. Returns true if it did.
function feedHunger(s, clicks, nowMs) {
  if (beastActive(s, nowMs) || clicks <= 0) return false;
  const h = hungerNow(s, nowMs) + clicks * hungerPerClick(s);
  s.hunger_ms = nowMs;
  if (h < HUNGER_MAX) { s.hunger = h; return false; }
  s.hunger = 0;
  s.beast_until_ms = nowMs + BEAST_SECS * 1000;
  if (!hasPerk(s, 'beast_tame')) s.halt_until_ms = Math.max(Number(s.halt_until_ms) || 0, s.beast_until_ms);
  bump(s, 'beasts');
  return true;
}

// Golden snowflake: the very first catch is a starter gift; after that a random
// buff. `rand` is injectable for tests.
function rollGolden(s, nowMs, first, rand = Math.random) {
  if (first) return { kind: 'gift', amount: STARTER_GIFT };
  const r = rand();
  if (r < 0.5) return { kind: 'lucky', amount: Math.max(LUCKY_MIN, Math.round(perSec(s) * luckySecs(s))) };
  const kind = r < 0.8 ? 'frenzy' : 'rush';
  return { kind, until: nowMs + BUFFS[kind].secs * (hasPerk(s, 'buff_longer') ? 1.25 : 1) * 1000 };
}

// Red (Hunter) snowflake: win an hour of production, or the Sheriff takes a tithe.
function rollHunter(s, rand = Math.random) {
  return rand() < (hasPerk(s, 'sheriff_luck') ? 0.65 : 0.5)
    ? { kind: 'win', amount: Math.max(HUNTER_WIN_MIN, Math.round(perSec(s) * HUNTER_WIN_SECS)) }
    : { kind: 'loss', amount: -Math.floor(s.balance * HUNTER_TITHE) };
}

// Advent calendar: Dec 1-25 (Athens), one present a day.
const adventToday = (nowMs) => { const a = athens(nowMs); return a.month === 12 && a.day <= 25 ? a.date : null; };
const adventPresent = (s) => Math.max(ADVENT_MIN, Math.round(perSec(s) * ADVENT_SECS));

// Achievements, each +ACH_BONUS to everything. Checked after every action.
const helperTotal = (s) => Object.values(s.helpers).reduce((a, b) => a + b, 0);
const ACHIEVEMENTS = [
  { id: 'snow_1k', name: 'Πρώτο Φτυάρι', desc: 'Clear 1,000 snow.', test: (s) => s.total >= 1e3 },
  { id: 'snow_1m', name: 'Εκατομμυριούχος του Χιονιού', desc: 'Clear a million snow.', test: (s) => s.total >= 1e6 },
  { id: 'snow_1b', name: 'Χιονοδισεκατομμύρια', desc: 'Clear a billion snow.', test: (s) => s.total >= 1e9 },
  { id: 'snow_1t', name: 'Πρόεδρος Snow σε Αναμονή', desc: 'Clear a trillion snow.', test: (s) => s.total >= 1e12 },
  { id: 'ghouls_50', name: 'Ghoul Union', desc: 'Own 50 ghouls with shovels.', test: (s) => s.helpers.ghoul >= 50 },
  { id: 'helpers_100', name: 'Επιχειρηματίας του Χειμώνα', desc: 'Own 100 helpers.', test: (s) => helperTotal(s) >= 100 },
  { id: 'helpers_all', name: 'Όλη η Αθήνα Φτυαρίζει', desc: 'Own at least one of every helper.', test: (s) => HELPERS.every((h) => s.helpers[h.id] > 0) },
  { id: 'steak', name: 'Stake, not Steak', desc: 'Get the Sheriff\'s stake.', test: (s) => s.tool >= 3 },
  { id: 'tool_top', name: 'Ο Πρίγκιπας Οδηγεί', desc: "Get the Prince's Plow.", test: (s) => s.tool >= 5 },
  { id: 'tool_calypso', name: 'Στο Νησί της Καλυψούς', desc: 'Get the top tool.', test: (s) => s.tool >= TOOLS.length - 1 },
  { id: 'upgrades_10', name: 'Upgrade Fever', desc: 'Buy 10 helper upgrades.', test: (s) => s.upgrades.length >= 10 },
  { id: 'golden_10', name: 'Χρυσοθήρας', desc: 'Catch 10 golden snowflakes.', test: (s) => stat(s, 'golden') >= 10 },
  { id: 'golden_50', name: 'Golden Retriever', desc: 'Catch 50 golden snowflakes.', test: (s) => stat(s, 'golden') >= 50 },
  { id: 'hunter_win', name: 'Survived the Sheriff', desc: 'Win a red snowflake\'s gamble.', test: (s) => stat(s, 'hunter_wins') >= 1 },
  { id: 'hunter_loss', name: 'Φορολογήθηκες', desc: 'Lose a red snowflake\'s gamble.', test: (s) => stat(s, 'hunter_losses') >= 1 },
  { id: 'beast', name: 'Το Θηρίο Ξύπνησε', desc: 'Click until the Beast wakes.', test: (s) => stat(s, 'beasts') >= 1 },
  { id: 'breach_ok', name: 'Η Μασκαράτα Σώθηκε', desc: 'Cover up 10 Masquerade breaches.', test: (s) => stat(s, 'breach_ok') >= 10 },
  { id: 'breach_fail', name: 'Breach!', desc: 'Let a Masquerade breach slip.', test: (s) => stat(s, 'breach_fail') >= 1 },
  { id: 'advent_5', name: 'Αντίστροφη Μέτρηση', desc: 'Open 5 advent presents.', test: (s) => stat(s, 'advent_days') >= 5 },
  { id: 'gift', name: 'Ο Άγιος Βασίλης των Kindred', desc: 'Send snow to another Kindred.', test: (s) => stat(s, 'gifts') >= 1 },
  { id: 'diablerie', name: 'Diablerist', desc: 'Commit Diablerie.', test: (s) => (Number(s.prestige) || 0) >= 1 },
  // Late game (12-14)
  { id: 'snow_1q', name: 'Πρόεδρος Snow', desc: 'Clear a quadrillion snow.', test: (s) => s.total >= 1e15 },
  { id: 'snow_1qi', name: 'Η Πάνεμ του Χιονιού', desc: 'Clear a quintillion snow.', test: (s) => s.total >= 1e18 },
  { id: 'helpers_500', name: 'Μεγαλοεργοδότης', desc: 'Own 500 helpers.', test: (s) => helperTotal(s) >= 500 },
  { id: 'sun', name: 'Ναι, Αυτός', desc: 'Own the Sun.', test: (s) => s.helpers.sun > 0 },
  { id: 'upgrades_all', name: 'Όλα τα Upgrades', desc: 'Buy every helper upgrade.', test: (s) => UPGRADES.every((u) => s.upgrades.includes(u.id)) },
  { id: 'prestige_10', name: 'Elder Blood', desc: 'Reach Blood Potency 10.', test: (s) => (Number(s.prestige) || 0) >= 10 },
  { id: 'prestige_50', name: 'Μεθουσέλας', desc: 'Reach Blood Potency 50.', test: (s) => (Number(s.prestige) || 0) >= 50 },
  { id: 'perks_all', name: 'Δεσμός Αίματος', desc: 'Buy the six first Blood Bond perks.', test: (s) => FIRST_PERKS.every((id) => hasPerk(s, id)) },
  { id: 'nights_20', name: 'Είκοσι Νύχτες', desc: 'Play on 20 different nights.', test: (s) => stat(s, 'nights') >= 20 },
  // Κάλαντα (services/snowCarols.js, 12-16): carol_visits = havens that paid a treat
  { id: 'carols_10', name: 'Κάλαντα σε Δέκα Πόρτες', desc: 'Sing carols at 10 havens.', test: (s) => stat(s, 'carol_visits') >= 10 },
  { id: 'carol_boat_25', name: 'Φωταγωγημένο Καραβάκι', desc: 'Light 25 lights on your καραβάκι (sing well at 25 different doors).', test: (s) => Array.isArray(s.stats?.carol_orn) && s.stats.carol_orn.length >= 25 },
  // Secret: hidden until earned; each adds to the Diablerie bonus, not the badge bonus.
  { id: 'night_owl', secret: true, name: 'Κουκουβάγια', desc: 'Play between 03:00 and 05:00.', test: (s, t) => [3, 4].includes(athens(t).hour) },
  { id: 'xmas_day', secret: true, name: 'Χριστούγεννα στο Φτυάρι', desc: 'Play on Christmas Day.', test: (s, t) => athens(t).md === '12-25' || !!stat(s, 'grass_xmas') },
  { id: 'new_year', secret: true, name: 'Πρώτη Φτυαριά', desc: 'Play in the first hour of the New Year.', test: (s, t) => { const d = athens(t); return d.md === '01-01' && d.hour === 0; } },
  { id: 'kotes_13', secret: true, name: 'Δεκατρείς Κότες', desc: 'Own exactly 13 Κότες.', test: (s) => s.helpers.kotes === 13 },
  { id: 'santa', secret: true, name: 'Ο Αληθινός Άγιος Βασίλης', desc: 'Send 10 gifts.', test: (s) => stat(s, 'gifts') >= 10 },
  { id: 'hunted', secret: true, name: 'Θήραμα', desc: 'Lose to the Hunter 5 times.', test: (s) => stat(s, 'hunter_losses') >= 5 },
  { id: 'claws_only', secret: true, name: 'Με τα Νύχια', desc: 'Clear a million snow without a single helper.', test: (s) => s.total >= 1e6 && helperTotal(s) === 0 && !(Number(s.prestige) > 0) }, // Diablerie empties helpers: not this
  { id: 'carol_perfect', secret: true, name: 'Χρυσό Τρίγωνο', desc: 'Play a whole carol without missing a single tile.', test: (s) => stat(s, 'carol_perfect') >= 1 },
  // Κάλαντα παρέα (12-22): carol_parts = the parts besides the melody played to a C or better; carol_answers = παρέες answered at your door
  { id: 'carol_band', secret: true, name: 'Όλη η Ορχήστρα', desc: 'Play the τρίγωνο, the bass and the second voice in Κάλαντα.', test: (s) => Array.isArray(s.stats?.carol_parts) && s.stats.carol_parts.length >= 3 },
  { id: 'carol_host', secret: true, name: 'Ανοιχτή Πόρτα', desc: 'Answer 5 παρέες that sang at your door.', test: (s) => stat(s, 'carol_answers') >= 5 },
  { id: 'long_sleep', secret: true, name: 'Ύπνος του Δικαίου', desc: 'Stay away long enough that your helpers stop working.', test: (s) => stat(s, 'long_sleep') >= 1 },
  // `event`: not even a "???" row, a count or a news line says it exists until the player has it (user rule 12-16)
  { id: 'ski_beat', secret: true, event: true, name: 'Πιο Χαλαρός από τον Θηριάνθρωπο', desc: 'Leave the Θηριάνθρωπος to his view at 2,027 metres and ski on.', test: (s) => Number(s.stats?.ski?.beat) >= 1 },
  { id: 'ski_champ', secret: true, event: true, name: 'Πρωτοχρονιά στην Κορυφή', desc: 'Close the first day of the year on top of the Κατάβαση score board.', test: (s) => Number(s.stats?.ski?.champ) >= 1 },
];
const SECRET_IDS = new Set(ACHIEVEMENTS.filter((a) => a.secret).map((a) => a.id));
const EVENT_BADGE_IDS = new Set(ACHIEVEMENTS.filter((a) => a.event).map((a) => a.id));

// A new Athens night with the game open: counts toward nights_20.
function noteNight(s, nowMs) {
  const d = athens(nowMs).date;
  if (s.stats.night_last === d) return;
  s.stats.night_last = d;
  bump(s, 'nights');
}
function checkAchievements(s, nowMs = Date.now()) {
  const fresh = ACHIEVEMENTS.filter((a) => !s.achievements.includes(a.id) && a.test(s, nowMs)).map((a) => a.id);
  s.achievements.push(...fresh);
  return fresh;
}

// Winter season label: "2026" runs from about mid-March 2026 to mid-March 2027,
// so one December plus its January/February share a leaderboard.
// Time actually spent playing: the gap between two requests of one player
// counts when it is at most PLAY_GAP_MS (clicks flush every second while they
// play, so a longer silence means they walked away).
const PLAY_GAP_MS = 60000;
function notePlay(s, nowMs) {
  const gap = nowMs - stat(s, 'seen_ms');
  if (gap > 0 && gap <= PLAY_GAP_MS) bump(s, 'play_s', gap / 1000);
  s.stats.seen_ms = nowMs;
}

// Only active player characters' names appear anywhere in the snow game (board,
// clans, gifts, live bar, gossip, retainer name pools, admin stats): played by
// someone, not hidden, dead, gone, exiled, missing or called away. SQL for alias `a`.
// Admin snow never counts anywhere (user 12-15): a character owned by an admin
// is left out of every board, total, goal, feed and name list, like a hidden one.
// One Storyteller plays in the open as an NPC (user 12-14, deliberately hardcoded,
// not a system): the admin "ST Kikos" is Θύμιος Ραντζαίος, Toreador. He has no
// characters row, so the snow queries read CHARS_SQL, the characters plus his
// one fixed row (user_id -1: no such user, so he passes the not-admin check and
// never shows anyone's avatar). Remove both lines to take him off the boards.
// ΕΣΠΑ = the ΑΑΔΕ's account = this one user (id 3 on prod; user 12-21: by id, not by display name). Tests point it at their own admin.
const ESPA = { userId: 3 };
const THYMIOS = { id: -1000006, name: 'Θύμιος Ραντζαίος', clan: 'Toreador', st: 'ST Kikos' };
// The snow save belongs to the PLAYER (user 12-17): after a death the new character plays the old
// save under the old name, clan and avatar, and nothing is transferred. snow_identity (migration
// 0106, written by the snow gate) points a player at the retired character that holds the save.
// savedSql(a): alias `a` is a character with a save to play.
const savedSql = (a, n = 'snow_sg') => `EXISTS (SELECT 1 FROM snow_game ${n} WHERE ${n}.character_id = ${a}.id AND (${n}.last_golden_at IS NOT NULL OR ${n}.total > 0))`;
// CHARS_SQL shows that retired character as played by the player's current one (its owner and its
// hidden/dead/left status) and leaves the current character out: it owns no save. It reads no
// snow_game, so queries that update snow_game through it take no extra locks.
const CHARS_SQL = `(SELECT c.id, c.name, c.clan,
    IF(cur.id IS NULL, c.user_id, cur.user_id) AS user_id, IF(cur.id IS NULL, c.is_hidden, cur.is_hidden) AS is_hidden,
    IF(cur.id IS NULL, c.is_deceased, cur.is_deceased) AS is_deceased, IF(cur.id IS NULL, c.is_left, cur.is_left) AS is_left,
    IF(cur.id IS NULL, c.is_exiled, cur.is_exiled) AS is_exiled, IF(cur.id IS NULL, c.is_missing, cur.is_missing) AS is_missing,
    IF(cur.id IS NULL, c.is_called, cur.is_called) AS is_called, c.retired_user_id
  FROM characters c
  LEFT JOIN snow_identity si ON si.character_id = c.id AND c.user_id IS NULL
  LEFT JOIN characters cur ON cur.user_id = si.user_id
  WHERE NOT (c.user_id IS NOT NULL AND EXISTS (SELECT 1 FROM snow_identity s2 JOIN characters o ON o.id = s2.character_id
                                               WHERE s2.user_id = c.user_id AND o.user_id IS NULL))
  UNION ALL SELECT ${THYMIOS.id}, '${THYMIOS.name}', '${THYMIOS.clan}', -1, 0, 0, 0, 0, 0, 0, NULL)`;
const notAdminSql = (a = 'c') => `NOT EXISTS (SELECT 1 FROM users snow_au WHERE snow_au.id = ${a}.user_id AND snow_au.role = 'admin')`;
const activeSql = (a = 'c') => `${a}.user_id IS NOT NULL AND COALESCE(${a}.is_hidden, 0) = 0 AND COALESCE(${a}.is_deceased, 0) = 0
  AND COALESCE(${a}.is_left, 0) = 0 AND COALESCE(${a}.is_exiled, 0) = 0 AND COALESCE(${a}.is_missing, 0) = 0 AND COALESCE(${a}.is_called, 0) = 0
  AND ${notAdminSql(a)}`;

// Board and clan totals also keep a RETIRED character's frozen save under its own name and clan
// (user 12-17): a new character after a death starts a fresh save, nothing is transferred.
// Hidden and admin-owned ones still never count, nor a player erased on request (services/userErasure.js).
// Nothing else (feed, gifts, name pools) uses this.
const scoredSql = (a = 'c') => `(${activeSql(a)} OR (${a}.user_id IS NULL AND ${a}.retired_user_id IS NOT NULL AND COALESCE(${a}.is_hidden, 0) = 0
  AND NOT EXISTS (SELECT 1 FROM users snow_ru WHERE snow_ru.id = ${a}.retired_user_id AND (snow_ru.role = 'admin' OR snow_ru.erased_at IS NOT NULL))))`;

// The season: December to 8 January (Athens), user's call 12-14. Season Y
// runs through 8 Jan Y+1 and closes at 00:00 Athens on 9 Jan (22:00 UTC on
// 8 Jan: Athens is UTC+2 all January). Outside that window the game and the
// snowfall are off whatever the admin switch says; with the switch left on,
// they come back by themselves on 1 December. Tests pin it open with
// SNOW_SEASON_ALWAYS_OPEN=true (tests/setup/env.js), or the suite would fail
// every January to November.
const seasonEnd = (season) => new Date(Date.UTC(Number(season) + 1, 0, 9) - 2 * 3600e3);
function seasonKey(now = new Date()) {
  const d = athens(now.getTime());
  return String(d.month === 1 && d.day <= 8 ? Number(d.date.slice(0, 4)) - 1 : Number(d.date.slice(0, 4)));
}
function seasonOpen(nowMs = Date.now()) {
  if (process.env.SNOW_SEASON_ALWAYS_OPEN === 'true') return true;
  const d = athens(nowMs);
  return d.month === 12 || (d.month === 1 && d.day <= 8);
}
// A finished season: its board is final and its top 3 are champions.
const seasonFinished = (season, nowMs = Date.now()) => nowMs >= seasonEnd(season).getTime();

module.exports = {
  TOOLS, HELPERS, HELPER_IDS, UPGRADES, UPGRADE_BY_ID, BUFFS, ACHIEVEMENTS, GROWTH, MAX_CPS, CLICK_WINDOW_SECS, FIRST_CLICK_SECS,
  OFFLINE_CAP_SECS, GOLDEN_COOLDOWN_SECS, LUCKY_SECS, LUCKY_MIN, STARTER_GIFT, HUNGER_MAX, HUNGER_PER_CLICK, HUNGER_DECAY, BEAST_SECS, BEAST_CLICK,
  BREACH_HALT_SECS, PRESTIGE_UNIT, PRESTIGE_BONUS, PERKS, PERK_BY_ID, hungerPerClick, keptUpgrades, BUY_COUNTS, helperPriceN, hasPerk, perkRank, perkCost, keepShare, breachHaltSecs, luckySecs, buffProd, upgradePrice, offlineCap, startTool, prestigeNeed, repairPotency, noteNight, GIFT_MAX_SHARE, GIFT_MIN, GIFT_TAX, GIFT_COOLDOWN_SECS, HUNTER_TITHE, EVENT_MULT,
  toolAt, nextToolPrice, parseHelpers, parseList, parseStats, stat, bump, helperPrice, helperMult, prestigeFor, mult,
  perSec, perClick, buffActive, beastActive, halted, factorAt, eventDay, grassDay, grassNow, GRASS_TOOLS, GRASS_HELPERS, grassOwned, grassPrice, grassRate, grassTouch, growGrass, athens, produced, allowedClicks, hungerNow, feedHunger,
  rollGolden, rollHunter, adventToday, adventPresent, checkAchievements, SECRET_IDS, EVENT_BADGE_IDS, LIVE, LIVE_MAX_MIN, STORM_MULT, STRIKE_DUES_SHARE, STRIKE_DUES_MIN, STRIKE_TIERS, strikePay, strikeActive, parseStrike, strikeRefund, RAIN_COOLDOWN_SECS, RAIN_LUCKY_SHARE, GOBLIN_CAP, GOBLIN_GAP_MS, GOBLIN_SECS, GOBLIN_MIN, liveActive, parseLive, secretCount, bloodBonus, seasonKey, seasonEnd, seasonOpen, seasonFinished, notePlay, activeSql, scoredSql, savedSql, notAdminSql, THYMIOS, ESPA, CHARS_SQL,
};
