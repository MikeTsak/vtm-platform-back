// services/snowElysium.js
//
// Το Ηλύσιο του Κίωνα Φραγκαή: the snow game's weekend management game (routes/snow.js
// /api/snow/ely, front/src/components/SnowElysium.jsx), a shelter in the Fallout Shelter mould.
// Open from the day the Helpers' union opens until the weekend closes (app_settings
// snow_strike: open_ms .. close_ms).
//
// Every player builds a Haven of rooms, three slots to a floor, and fills it with residents
// (164: the first 28 here, the rest in snowElysiumCast.js). The rooms are an Athens in miniature:
// the ΔΕΗ station makes power, ΕΥΔΑΠ water, the taverna food, the Aspropyrgos refinery fuel, the
// blood bank blood for the vampires; the Χιονομηχανή burns power and fuel and makes SNOW, the
// only thing that leaves the house. Everyone drinks water and eats food (a vampire drinks blood);
// a shortage that lasts sends residents out of the gate.
//   - SNOW is the only money: room types open at a population AND for snow, and every room,
//     upgrade, Haven dot and resident costs snow. Rooms fill up with what they make; the player
//     taps them to collect. A Rush fills a room at once, at the risk of an incident.
//   - The V5 Haven merits are rooms too (Hidden Armory, Cell, Watchmen, Laboratory, Library,
//     Location, Luxury, Postern, Security System, Surgery, Warding, Holy Ground, Shrine, Business
//     Establishment, Furcus, Machine Shop), each a house-wide effect by its dots; the Haven rating
//     (1-3) caps the floors and gates Cell, Laboratory and Business. The Haven Flaws (Creepy,
//     Haunted, Compromised, Shared) can be taken for snow now and a lasting cost; bought off later.
//   - Residents are bought with snow, by name or (cheaper) when one knocks at the gate. Each has
//     Physical, Social and Mental at 1-5 dots and one special ability; the tier (S-D) sets the
//     price. The old rules all stay: who can't share a house (hard), who quarrels (soft:
//     incidents), who are friends (more work), and every ability per room.
//   - Three daily objectives pay snow.
// Money is scaled by S, fixed when the house is founded (a share of the balance), so a house of
// 1,000 snow and one of a trillion play the same game. Snow made counts as cleared (board
// total) once collected; everything bought comes off the balance only.
// Pure and deterministic: every roll (incidents, gate, rush, raids) comes from the
// house's seed and a counter or a time bucket, so a re-settle or a retried request never
// rerolls. Tests: tests/snowElysium.test.js; balance: scripts/elysium_sim.js.

const CAST = require('./snowElysiumCast');

const WINGS = [
  { id: 'forge', name: 'Το Εργαστήριο', slots: 3 },
  { id: 'yard', name: 'Η Αυλή του Χιονιού', slots: 3 },
  { id: 'cellar', name: 'Το Κελάρι', slots: 3 },
  { id: 'hall', name: 'Η Μεγάλη Αίθουσα', slots: 3 },
  { id: 'tower', name: 'Ο Πύργος', slots: 1 },
];
const WING_IDX = Object.fromEntries(WINGS.map((w, i) => [w.id, i]));

// fee = permille of S to let them in; work = permille of S per hour in a healthy wing;
// chaos = wing damage points per hour (a wing breaks at 100); likes = the wing that pays them 1.5x;
// only = the only wings they can live in; bound = why they can't leave; wingWork / wingChaos =
// what they do to the others in their wing (added together, e.g. -0.3 = 30% less damage).
const BASE = [
  // Αρχαία Ελλάδα
  { id: 'minotaur', name: 'Μινώταυρος', kind: 'greek', fee: 130, work: 9, chaos: 4, likes: 'cellar', bound: 'Δεν βρίσκει την έξοδο. Ποτέ δεν τη βρήκε.', lore: 'Διάβασε «λαβύρινθος» στην αγγελία και ήρθε με τα πόδια. Το Ηλύσιο έχει σαράντα διαδρόμους και δεν θα ξαναβγεί ποτέ.' },
  { id: 'sisyphus', name: 'Σίσυφος', kind: 'greek', fee: 60, work: 7, chaos: 0.3, likes: 'yard', bound: 'Ακόμα σπρώχνει τη χιονόμπαλα. Αν σταματήσει, πάει ο κόσμος.', lore: 'Ο πιο συνεπής εργάτης του κτιρίου. Κάνει το ίδιο πράγμα εδώ και χιλιάδες χρόνια και σήμερα, για πρώτη φορά, η δουλειά του έχει πραγματικό αντικείμενο.' },
  { id: 'cyclops', name: 'Πολύφημος', kind: 'greek', fee: 100, work: 10, chaos: 2.5, likes: 'forge', tags: ['giant'], lore: 'Ένα μάτι, τέσσερα φτυάρια, καθόλου υπομονή. Αν τον ρωτήσεις πώς τον λένε, θα πει «Κανένας» και θα το απολαύσει.' },
  { id: 'hephaestus', name: 'Ήφαιστος', kind: 'greek', fee: 120, work: 8, chaos: 1, likes: 'forge', tags: ['fire'], wingChaos: -0.3, lore: 'Φτιάχνει, επισκευάζει και δεν μιλάει για τη γυναίκα του. Όπου υπάρχει εργαστήριο, ό,τι σπάει φτιάχνεται πριν προλάβεις να το δεις.' },
  { id: 'ares', name: 'Άρης', kind: 'greek', fee: 90, work: 6, chaos: 5, likes: 'forge', lore: 'Θεός του πολέμου, με ανεπίσημη ειδίκευση στα πάρτι που τελειώνουν άσχημα. Δουλεύει μόνο όταν έχει καβγά στον ορίζοντα.' },
  { id: 'athena', name: 'Αθηνά', kind: 'greek', fee: 140, work: 11, chaos: 0.8, likes: 'hall', lore: 'Στρατηγός, σοφή, με περγαμηνά για κάθε πρόβλημα. Έχει κρατήσει το όνομα της πόλης για τον εαυτό της και ο θείος της το έχει πάρει προσωπικά.' },
  { id: 'poseidon', name: 'Ποσειδώνας', kind: 'greek', fee: 130, work: 9, chaos: 2.5, likes: 'yard', lore: 'Ήρθε επειδή άκουσε ότι χιονίζει και θέλει να δει τι είναι αυτό το νερό που δεν ρέει. Κρατάει ακόμα μνησικακία για ένα ελαιόδεντρο.' },
  { id: 'dionysus', name: 'Διόνυσος', kind: 'greek', fee: 110, work: 4, chaos: 3, likes: 'hall', wingWork: 0.2, lore: 'Δεν κάνει σχεδόν τίποτα, αλλά όλοι γύρω του δουλεύουν πιο χαρούμενα. Λέγεται ότι το κρασί του έχει χιόνι από πάνω.' },
  { id: 'satyr', name: 'Σάτυρος', kind: 'greek', fee: 40, work: 3, chaos: 2, likes: 'hall', lore: 'Κέρατα, πόδια τράγου και μια πολύ ισχνή αίσθηση του ορίου. Έχει ήδη πάρει δύο προειδοποιήσεις και δεν ξέρει ποιες.' },
  { id: 'nymph', name: 'Νύμφη', kind: 'greek', fee: 60, work: 5, chaos: 0.5, likes: 'yard', lore: 'Ζει σε μια κοιλάδα που δεν υπάρχει πια και κάνει χιονάνθρωπους με αυτό που της μένει από φύση.' },
  { id: 'medusa', name: 'Μέδουσα', kind: 'greek', fee: 200, work: 22, chaos: 1, likes: 'cellar', alone: 'Όποιος μένει στο ίδιο δωμάτιο την κοιτάζει κάποια στιγμή, και γίνεται άγαλμα. Τα αγάλματα δεν φτυαρίζουν.', lore: 'Η πιο παραγωγική ένοικος του Ηλυσίου: το βλέμμα της κάνει το χιόνι πέτρα, και την πέτρα την πετάς. Θέλει όμως δωμάτιο μόνη της.' },
  { id: 'hades', name: 'Άδης', kind: 'greek', fee: 150, work: 12, chaos: 1.2, only: ['cellar'], lore: 'Ο άρχοντας των νεκρών δέχτηκε την πρόσκληση με έναν όρο: να μείνει στο υπόγειο. Στον όροφο ο Ήλιος τον θυμώνει.' },
  { id: 'demeter', name: 'Δήμητρα', kind: 'greek', fee: 100, work: 8, chaos: 0.6, likes: 'hall', lore: 'Θεά της σοδειάς, χωρίς καμία σοδειά για τον χειμώνα. Δουλεύει σκληρά, για να μη σκέφτεται ποιον να μην ξαναδεί.' },
  { id: 'cerberus', name: 'Κέρβερος', kind: 'greek', fee: 80, work: 5, chaos: 1.8, likes: 'cellar', wingChaos: -0.2, lore: 'Τρία κεφάλια, ένα κόκαλο, κανένα σχέδιο. Φυλάει την πόρτα και δαγκώνει όποιον ανεβάζει τη φωνή.' },
  { id: 'helios', name: 'Ήλιος', kind: 'greek', fee: 160, work: 13, chaos: 1.5, only: ['yard'], tags: ['sun', 'fire'], lore: 'Ναι, αυτός. Δέχτηκε να λιώσει το χιόνι με το ζόρι: λέει ότι δεν είναι δουλειά αλλά τιμωρία. Είναι η μόνη φορά που τον έχουν προσλάβει.' },
  // Βρικόλακες
  { id: 'vrykolakas', name: 'Βρυκόλακας', kind: 'vampire', fee: 90, work: 7, chaos: 2, only: ['cellar', 'hall', 'tower'], tags: ['vampire'], lore: 'Ο κλασικός, με το λευκό πρόσωπο και το βλέμμα από τα παλιά χρόνια. Ζητάει μόνο να μην ανοίξει κανείς το παράθυρο.' },
  { id: 'nosferatu', name: 'Nosferatu του Υπονόμου', kind: 'vampire', fee: 50, work: 5, chaos: 1, likes: 'cellar', only: ['cellar', 'hall', 'tower'], tags: ['vampire'], lore: 'Δεν βλέπει φως ούτε φωτογραφία. Ξέρει όμως κάθε κρυφό πέρασμα της Αθήνας, και αυτό τον κάνει αναντικατάστατο.' },
  { id: 'toreador', name: 'Toreador Ποιητής', kind: 'vampire', fee: 80, work: 5, chaos: 1.5, likes: 'hall', only: ['cellar', 'hall', 'tower'], tags: ['vampire'], wingWork: 0.1, lore: 'Γράφει σονέτα στο χιόνι και θέλει να τα κρατήσει. Ο λόγος του δεν σηκώνει φτυάρι, αλλά ανεβάζει το ηθικό.' },
  { id: 'brujah', name: 'Brujah Πανκ', kind: 'vampire', fee: 70, work: 4, chaos: 4, likes: 'cellar', only: ['cellar', 'hall', 'tower'], tags: ['vampire'], lore: 'Ήρθε επειδή υπήρχε ουρά και δεν του άρεσε. Έσπασε τρία πράγματα ήδη, με τη δικαιολογία ότι είναι «πολιτική δράση».' },
  { id: 'tremere', name: 'Tremere της Chantry', kind: 'vampire', fee: 120, work: 9, chaos: 1.2, likes: 'tower', only: ['cellar', 'hall', 'tower'], tags: ['vampire', 'magic'], lore: 'Έφερε ένα τελετουργικό για το πώς να λιώνει το χιόνι. Δεν λέει πόσους κόστισε. Η Chantry το έχει στα βιβλία της ως «έρευνα».' },
  // Θηρία και μάγοι
  { id: 'werewolf', name: 'Λυκάνθρωπος', kind: 'beast', fee: 100, work: 9, chaos: 4.5, likes: 'forge', tags: ['werewolf'], lore: 'Δουλεύει όλη μέρα και μετατρέπεται με το φεγγάρι. Η μισή του αμοιβή πηγαίνει στις ζημιές που κάνει όταν αλλάζει.' },
  { id: 'mage', name: 'Μάγος', kind: 'beast', fee: 130, work: 10, chaos: 1.2, likes: 'tower', tags: ['magic'], lore: 'Έχει ένα ραβδί, δύο βιβλία και ένα σημείωμα που λέει «μην ξεχάσεις να σβήσεις το κερί». Το έχει ξεχάσει.' },
  // Χριστούγεννα
  { id: 'santa', name: 'Άγιος Βασίλης', kind: 'xmas', fee: 170, work: 12, chaos: 0.5, likes: 'hall', wingWork: 0.15, lore: 'Ήρθε από την Καισάρεια με το έλκηθρο και μια βασιλόπιτα που της λείπει ένα κομμάτι. Δουλεύει όλη νύχτα και ανεβάζει τη διάθεση όλων.' },
  { id: 'elf', name: 'Ξωτικό', kind: 'xmas', fee: 40, work: 6, chaos: 0.3, likes: 'forge', lore: 'Μικρό, ταχύτατο, χωρίς σωματείο. Δουλεύει δώδεκα ώρες και ζητάει μόνο ένα φλιτζάνι ζεστό ποτό.' },
  { id: 'kallikantzaros', name: 'Καλικάντζαρος', kind: 'xmas', fee: 30, work: 3, chaos: 4.5, likes: 'cellar', tags: ['goblin'], lore: 'Βγαίνει από τη γη τις δώδεκα μέρες. Πριονίζει το δέντρο του κόσμου και κάνει ό,τι του κοστίζει το πολύ ένα χαμόγελο.' },
  { id: 'krampus', name: 'Κράμπους', kind: 'xmas', fee: 90, work: 6, chaos: 3.5, likes: 'cellar', lore: 'Ήρθε από τις Άλπεις για να φυλάξει τα άτακτα παιδιά. Τα παιδιά είναι όλα στο ισόγειο και ο Κράμπους κρατάει αλυσίδες.' },
  { id: 'snowman', name: 'Χιονάνθρωπος', kind: 'xmas', fee: 20, work: 5, chaos: 0.2, likes: 'yard', only: ['yard', 'cellar', 'hall', 'tower'], tags: ['cold'], lore: 'Φτιάχτηκε από παιδιά με καρότο και καθόλου πρόνοια. Δουλεύει δωρεάν, αρκεί να μην τον βάλεις δίπλα σε φωτιά.' },
  { id: 'priest', name: 'Παπάς του Αγιασμού', kind: 'xmas', fee: 70, work: 4, chaos: 0.3, likes: 'hall', tags: ['holy'], wingChaos: -0.3, lore: 'Έρχεται με αγιασμό και ένα βασιλικό. Όπου περάσει, ηρεμούν οι καβγάδες. Οι νυχτερινοί επισκέπτες προτιμούν να μην τον συναντούν.' },
];
const CREATURES = [...BASE, ...CAST.EXTRA];
const BY_ID = new Map(CREATURES.map((c) => [c.id, c]));

// Pairs. `a` and `b` are creature ids or '#tag'. hard = can't share a house at all; soft = may
// share, a shared wing breaks faster; friend = work better together in the same wing.
const BASE_HARD = [
  { a: '#vampire', b: '#werewolf', why: 'Βρικόλακας και Λυκάνθρωπος στο ίδιο σπίτι; Μόνο στις ταινίες, και εκεί δεν τελείωσε καλά.' },
  { a: '#vampire', b: 'priest', why: 'Ο Παπάς έχει αγιασμό στην τσέπη και δεν διστάζει να τον χρησιμοποιήσει.' },
  { a: 'satyr', b: 'nymph', why: 'Έχει κατατεθεί αγωγή και ο Σάτυρος απαγορεύεται να πλησιάζει τη Νύμφη.' },
  { a: 'medusa', b: 'athena', why: 'Η Αθηνά την έκανε τέρας και η Μέδουσα δεν το έχει ξεχάσει.' },
  { a: 'mage', b: '#werewolf', why: 'Ο Μάγος έφερε αλάτι, ασήμι και ένα βιβλίο. Ο Λυκάνθρωπος διάβασε μόνο το «ασήμι».' },
  { a: 'helios', b: 'kallikantzaros', why: 'Ο Καλικάντζαρος κρύβεται από το φως. Ο Ήλιος τον ψάχνει με μεγάλη ευχαρίστηση.' },
];
const BASE_SOFT = [
  { a: 'ares', b: 'athena', why: 'Ο πόλεμος εναντίον της στρατηγικής: ο Άρης χτυπάει πρώτος, η Αθηνά έχει ήδη κερδίσει.' },
  { a: 'poseidon', b: 'athena', why: 'Ο Ποσειδώνας δεν έχει συγχωρήσει το ελαιόδεντρο. Η Αθηνά δεν έχει σκοπό να συγχωρηθεί.' },
  { a: 'ares', b: 'hephaestus', why: 'Ο Ήφαιστος ξέρει τι έγινε στο κρεβάτι του με την Αφροδίτη. Ο Άρης το ξέρει επίσης και δεν το βρίσκει αστείο.' },
  { a: 'demeter', b: 'hades', why: 'Η Δήμητρα δεν του μιλάει από τότε που πήρε την κόρη της. Οι υπόλοιποι μιλάνε χαμηλά στο διπλανό δωμάτιο.' },
  { a: 'dionysus', b: 'athena', why: 'Η Αθηνά δουλεύει, ο Διόνυσος γιορτάζει. Κάθε μέρα η ίδια διαφωνία για το ποιος κάνει τη δουλειά.' },
  { a: 'dionysus', b: 'priest', why: 'Ο Παπάς πίνει αγιασμό. Ο Διόνυσος του προσφέρει κρασί. Κανείς από τους δύο δεν υποχωρεί.' },
  { a: 'cerberus', b: '#werewolf', why: 'Δύο που νομίζουν ότι είναι ο καλύτερος σκύλος. Και οι δύο έχουν δίκιο ως προς τα δόντια.' },
  { a: 'cerberus', b: 'kallikantzaros', why: 'Ο Κέρβερος τον μυρίζει και ξέρει ότι έρχεται για κόκαλο.' },
  { a: 'toreador', b: 'brujah', why: 'Ο ποιητής εναντίον του πανκ: ο ένας γράφει στίχους για τον άλλον και ο άλλος τους σκίζει.' },
  { a: 'toreador', b: 'nosferatu', why: 'Ο Toreador λέει «σιχάθηκα τη φάτσα σου» και ο Nosferatu απαντά: «ούτε εγώ τη δική σου, αλλά εσύ βρίσκεις καθρέφτη».' },
  { a: 'brujah', b: 'tremere', why: 'Ο Brujah λέει ότι η Chantry είναι οικογένεια ευγενών. Ο Tremere το γράφει στα σημειώματά του.' },
  { a: 'tremere', b: 'mage', why: 'Δύο που ισχυρίζονται ότι ξέρουν τη μαγεία. Κανείς δεν ξέρει ποιος λέει ψέματα, και οι δύο δανείζονται βιβλία.' },
  { a: 'santa', b: 'krampus', why: 'Ο Άγιος Βασίλης δίνει δώρα, ο Κράμπους παίρνει παιδιά. Και οι δύο νομίζουν ότι είναι το αφεντικό.' },
  { a: 'santa', b: 'kallikantzaros', why: 'Οι Καλικάντζαροι κλέβουν τα δώρα από το έλκηθρο και ο Άγιος Βασίλης το ξέρει.' },
  { a: 'elf', b: 'kallikantzaros', why: 'Το Ξωτικό τακτοποιεί, ο Καλικάντζαρος σκορπίζει. Η διαφωνία έχει διάρκεια μέχρι τα Φώτα.' },
  { a: 'krampus', b: 'kallikantzaros', why: 'Δύο υποψήφιοι για τον πραγματικό διάβολο των Χριστουγέννων. Δεν υπάρχει εκλογική επιτροπή.' },
  { a: 'snowman', b: 'hephaestus', why: 'Ο Ήφαιστος ανάβει το καμίνι. Ο Χιονάνθρωπος ιδρώνει, και αυτό σημαίνει νερό στο πάτωμα.' },
  { a: 'snowman', b: '#fire', why: 'Ό,τι έχει φωτιά βλέπει τον Χιονάνθρωπο με ανησυχία και ο Χιονάνθρωπος το βλέπει ως απειλή.' },
  { a: 'werewolf', b: 'minotaur', why: 'Δύο θηρία, ένα κεφάλι ταύρου και ένα λύκου. Αναζητείται ο βασικός τρόμος του σπιτιού.' },
  { a: 'nymph', b: 'poseidon', why: 'Η Νύμφη έχει ιστορικό με τον Ποσειδώνα και αυτό που της έκανε δεν είναι ιστορία για παιδιά.' },
  { a: 'nymph', b: 'werewolf', why: 'Μια ήρεμη νύμφη δίπλα σε έναν λυκάνθρωπο σε προετοιμασία για το φεγγάρι.' },
  { a: 'minotaur', b: 'cyclops', why: "Ποιος από τους δύο είναι το πιο φοβερό τέρας του σπιτιού; Έχει ήδη πέσει ένας τοίχος γι' αυτό." },
  { a: 'medusa', b: 'sisyphus', why: 'Η Μέδουσα κοίταξε τη χιονόμπαλα του Σίσυφου και αυτή έγινε βράχος. Ο Σίσυφος δεν διαμαρτυρήθηκε: τώρα είναι πιο βαριά.' },
  { a: 'vrykolakas', b: 'brujah', why: 'Ο αρχαίος βρικόλακας δεν αντέχει τους νέους με το σκούφο και τα τατουάζ.' },
  { a: 'ares', b: 'dionysus', why: 'Μεθυσμένος πόλεμος: ο Διόνυσος μοιράζει κρασί, ο Άρης το αναλαμβάνει σαν πρόκληση.' },
];
const BASE_FRIEND = [
  { a: 'santa', b: 'elf', why: 'Το Ξωτικό ξέρει τον Άγιο Βασίλη από το εργαστήριο του και δουλεύουν χωρίς λέξη.' },
  { a: 'santa', b: 'snowman', why: 'Ο Άγιος Βασίλης έχει πάντα ένα καρότο για τον Χιονάνθρωπο.' },
  { a: 'elf', b: 'snowman', why: 'Το Ξωτικό στολίζει τον Χιονάνθρωπο κάθε πρωί και εκείνος στέκεται ακίνητος.' },
  { a: 'poseidon', b: 'cyclops', why: 'Ο Πολύφημος είναι γιος του Ποσειδώνα και του έφερε ένα καλάθι με μύδια.' },
  { a: 'cyclops', b: 'hephaestus', why: 'Οι Κύκλωπες δούλευαν στο καμίνι του Ήφαιστου. Η δουλειά τους ήταν πάντα στο ίδιο μέρος.' },
  { a: 'athena', b: 'hephaestus', why: 'Η θεά της τέχνης με τον θεό του καμινιού: δεν τους χρειάζεται εξήγηση για να δουλέψουν μαζί.' },
  { a: 'hades', b: 'cerberus', why: 'Ο Κέρβερος του φέρνει κάθε βράδυ τα παπούτσια του και εκείνος του ρίχνει ένα κόκαλο.' },
  { a: 'hades', b: 'nosferatu', why: 'Δύο που ξέρουν το υπόγειο και δεν χρειάζονται φως για να συνεννοηθούν.' },
  { a: 'dionysus', b: 'satyr', why: 'Ο Σάτυρος ήταν πάντα στη συνοδεία του Διόνυσου. Ούτε εδώ πρόκειται να τον αφήσει.' },
  { a: 'dionysus', b: 'toreador', why: 'Κρασί και ποίηση: η αρχαία συνταγή για ένα βράδυ που δεν θα θυμάται κανείς.' },
  { a: 'ares', b: 'brujah', why: 'Ο ένας ξέρει να ξεκινάει καβγά και ο άλλος ξέρει να τον τελειώνει. Δεν λένε ποιος είναι ποιος.' },
  { a: 'ares', b: '#werewolf', why: 'Φίλοι του καβγά, με κοινά ενδιαφέροντα στα δόντια και στις νύχτες με φεγγάρι.' },
  { a: 'helios', b: 'demeter', why: 'Η σοδειά θέλει ήλιο, ο ήλιος θέλει σοδειά. Δουλεύουν μαζί από την πρώτη μέρα.' },
  { a: 'priest', b: 'demeter', why: 'Η Δήμητρα φέρνει το ψωμί και ο Παπάς το ευλογεί. Πιστεύουν ότι είναι ομάδα.' },
  { a: 'sisyphus', b: 'nymph', why: 'Η Νύμφη βοηθάει να κυλήσει η χιονόμπαλα προς τα πάνω. Ο Σίσυφος δεν το ζήτησε και δεν της το έχει πει.' },
  { a: 'krampus', b: 'brujah', why: 'Ο Κράμπους και ο Brujah: δύο επαναστάτες χωρίς αιτία και με πολλές αλυσίδες.' },
  { a: 'vrykolakas', b: 'kallikantzaros', why: 'Δύο πλάσματα του λαού που βγαίνουν μόνο τη νύχτα και δεν χρειάζονται συστάσεις.' },
];
const HARD = [...BASE_HARD, ...CAST.HARD];
const SOFT = [...BASE_SOFT, ...CAST.SOFT];
const FRIEND = [...BASE_FRIEND, ...CAST.FRIEND];

const matches = (x, c) => (x[0] === '#' ? !!c.tags?.includes(x.slice(1)) : x === c.id);
const pairHit = (r, p, q) => (matches(r.a, p) && matches(r.b, q)) || (matches(r.a, q) && matches(r.b, p));
const LIST_KEY = new Map([[HARD, 'h'], [SOFT, 's'], [FRIEND, 'f']]);
const relMemo = new Map(); // pair lookups are memoised: the crew is re-rated on every settle
function rulesOf(list, p, q) {
  const k = LIST_KEY.get(list);
  if (!k) return list.find((r) => pairHit(r, p, q)) || null;
  const key = `${k}${p.id}|${q.id}`;
  if (!relMemo.has(key)) relMemo.set(key, list.find((r) => pairHit(r, p, q)) || null);
  return relMemo.get(key);
}

// Every house starts small: S (the scale every price and every snow payout is a permille of) is
// this share of the balance at founding, never under MIN_S. It grows with the Haven rating (HAVEN
// scale), so a house that grows pays more (and costs more) instead of the size being picked up front.
const FOUND_SHARE = 0.05;
const MIN_S = 1000;
const foundS = (balance) => Math.max(MIN_S, Math.floor((Number(balance) || 0) * FOUND_SHARE));

// ── Seeded rolls: a number in [0, 1) for (house seed, what, which) ──
function hash(str) {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (h2 >>> 0) * 4294967296 + (h1 >>> 0);
}
const roll = (seed, ...key) => (hash(`${seed}|${key.join('|')}`) % 1e9) / 1e9;

// ── The three attributes, the five supplies, the rooms ──
const STATS = ['phys', 'soc', 'men'];
const STAT_NAME = { phys: 'Physical', soc: 'Social', men: 'Mental' };
const RES = ['power', 'water', 'food', 'fuel', 'blood'];
const RES_NAME = { power: 'Ρεύμα', water: 'Νερό', food: 'Φαγητό', fuel: 'Καύσιμο', blood: 'Αίμα', snow: 'Χιόνι' };

// Room types. pop = residents needed before the type can be unlocked; unlock / build = permille of
// S (build rises 30% with each room of the type already standing); makes + stat + rate: what one
// resident of 3 dots makes in an hour at level 1 (snow: permille of S); draw = power an hour per
// slot of width; burns = what each working resident uses up an hour; beds (dorm), store (storage)
// per slot of width. The Haven merits (merit: true): max / min = their dots, need = the Haven
// rating they want, seats = 0 for a merit that works by itself (else its best resident's dots / 3
// scale it), fx = what each dot adds house-wide (fxOf), trains = the attribute it raises, once =
// one per Haven, cell = residents locked in it.
const TYPES = {
  // the first snow: Athens' own, falling through the pavement grate, shovelled in by hand (no power, no fuel)
  hatch: { name: 'Καταπακτή', pop: 0, unlock: 0, build: 16, makes: 'snow', stat: 'phys', rate: 5, draw: 0, manual: true, desc: 'Το χιόνι της Αθήνας πέφτει από τη σχάρα του πεζοδρομίου και οι ένοικοι το φτυαρίζουν μέσα. Δεν θέλει ρεύμα ούτε καύσιμο.' },
  dorm: { name: 'Κοιτώνας', pop: 0, unlock: 0, build: 14, beds: 4, draw: 0.4, desc: 'Κρεβάτια: 4 ανά θέση πλάτους, περισσότερα με κάθε επίπεδο.' },
  power: { name: 'Σταθμός ΔΕΗ', pop: 0, unlock: 0, build: 18, makes: 'power', stat: 'phys', rate: 9, draw: 0, desc: 'Ρεύμα για όλο το σπίτι.' },
  water: { name: 'ΕΥΔΑΠ', pop: 0, unlock: 0, build: 18, makes: 'water', stat: 'men', rate: 9, draw: 1, desc: 'Νερό: το πίνουν όλοι.' },
  food: { name: 'Ταβέρνα', pop: 0, unlock: 0, build: 18, makes: 'food', stat: 'soc', rate: 6, draw: 1, desc: 'Φαγητό για όσους δεν είναι βρικόλακες.' },
  fuel: { name: 'Διυλιστήριο Ασπροπύργου', pop: 5, unlock: 25, build: 24, makes: 'fuel', stat: 'phys', rate: 4, draw: 1.2, desc: 'Καύσιμο για τη Χιονομηχανή.' },
  machine: { name: 'Χιονομηχανή', pop: 6, unlock: 40, build: 36, makes: 'snow', stat: 'men', rate: 13, draw: 2, burns: { fuel: 1.5 }, desc: 'Καίει ρεύμα και καύσιμο και βγάζει χιόνι.' },
  blood: { name: 'Αιμοδοσία', pop: 9, unlock: 35, build: 28, makes: 'blood', stat: 'soc', rate: 4, draw: 1, desc: 'Αίμα για τους βρικόλακες (χωρίς αυτό τρώνε διπλό φαγητό).' },
  storage: { name: 'Αποθήκη', pop: 11, unlock: 30, build: 24, store: 40, draw: 0.4, desc: 'Μεγαλύτερες αποθήκες για όλα τα αγαθά.' },
  nuclear: { name: 'Αντιδραστήρας Δημόκριτος', pop: 21, unlock: 110, build: 70, makes: 'power', stat: 'phys', rate: 26, draw: 0, burns: { water: 1 }, desc: 'Πολύ ρεύμα, καίει νερό.' },
  magic: { name: 'Μαγικό Εργαστήριο', pop: 30, unlock: 160, build: 90, makes: 'snow', stat: 'men', rate: 22, draw: 2.5, burns: { blood: 1 }, desc: 'Καίει αίμα και βγάζει πολύ χιόνι.' },
  // ── Haven merits ──
  security: { name: 'Security System', merit: true, pop: 3, unlock: 15, build: 16, max: 5, seats: 0, draw: 0.5, fx: { risk: -0.12 }, desc: 'Κάθε τελεία: -12% πιθανότητα για περιστατικά σε όλο το σπίτι.' },
  watchmen: { name: 'Watchmen', merit: true, pop: 4, unlock: 15, build: 18, max: 5, seats: 0, draw: 0.3, fx: { guard: 0.3 }, desc: 'Τέσσερις θνητοί φρουροί ανά τελεία: σβήνουν μόνοι τους κάθε περιστατικό, σιγά σιγά.' },
  library: { name: 'Library', merit: true, pop: 5, unlock: 20, build: 24, max: 5, stat: 'men', trains: 'men', draw: 1, desc: 'Όσοι κάθονται εδώ ανεβάζουν τα Νοητικά τους. Σε Haven • μόνο μία τελεία.' },
  machineshop: { name: 'Machine Shop', merit: true, pop: 7, unlock: 25, build: 26, max: 5, stat: 'phys', trains: 'phys', draw: 1.2, fx: { build: 0.08 }, desc: 'Κάθε τελεία: -8% στο χτίσιμο και στις αναβαθμίσεις. Όσοι δουλεύουν εδώ ανεβάζουν τα Σωματικά τους.' },
  armory: { name: 'Hidden Armory', merit: true, pop: 8, unlock: 20, build: 20, max: 5, stat: 'phys', draw: 0.5, fx: { tap: 0.5 }, desc: 'Κάθε τελεία: +50% σε κάθε σου πάτημα πάνω σε περιστατικό.' },
  location: { name: 'Location', merit: true, pop: 10, unlock: 40, build: 30, max: 1, seats: 0, once: true, draw: 0, fx: { out: 0.1 }, desc: 'Η καλή γειτονιά: +10% σε ό,τι βγάζει κάθε δωμάτιο.' },
  luxury: { name: 'Luxury', merit: true, pop: 12, unlock: 45, build: 34, max: 1, once: true, stat: 'soc', trains: 'soc', draw: 1.5, fx: { happy: 15 }, desc: '+15 κέφι σε όλους. Όσοι φιλοξενούν εδώ ανεβάζουν τα Κοινωνικά τους.' },
  postern: { name: 'Postern', merit: true, pop: 12, unlock: 25, build: 22, max: 5, seats: 0, draw: 0.2, fx: { rush: -0.04, gate: 0.2 }, desc: 'Η μυστική έξοδος: κάθε τελεία -4% ρίσκο στο Rush και πιο συχνά χτυπήματα στην πύλη.' },
  cell: { name: 'Cell', merit: true, pop: 14, unlock: 30, build: 24, max: 3, need: 2, cell: true, draw: 0.4, desc: 'Δύο θέσεις ανά τελεία. Όποιος κλειδωθεί εδώ δεν δουλεύει, δεν μαλώνει, τρώει τα μισά και δεν φεύγει ποτέ.' },
  lab: { name: 'Laboratory', merit: true, pop: 14, unlock: 60, build: 40, max: 5, need: 2, stat: 'men', draw: 1.5, fx: { snow: 0.1 }, desc: 'Κάθε τελεία: +10% χιόνι από τις Χιονομηχανές.' },
  surgery: { name: 'Surgery', merit: true, pop: 16, unlock: 50, build: 36, max: 1, once: true, stat: 'men', draw: 1, fx: { blood: 0.4 }, desc: '+40% αίμα από κάθε Αιμοδοσία.' },
  business: { name: 'Business Establishment', merit: true, pop: 18, unlock: 70, build: 50, min: 2, max: 3, need: 2, makes: 'snow', stat: 'soc', rate: 5, draw: 1, fx: { risk: 0.1 }, desc: 'Μια επιχείρηση στο ισόγειο: βγάζει χιόνι από τα Κοινωνικά, χωρίς καύσιμο. Είναι όμως στον χάρτη: +10% περιστατικά ανά τελεία.' },
  warding: { name: 'Warding', merit: true, pop: 20, unlock: 60, build: 36, max: 5, seats: 0, draw: 0.5, fx: { ward: 0.15 }, desc: 'Κάθε τελεία: -15% περιστατικά στο Μαγικό Εργαστήριο και στον Αντιδραστήρα, και διώχνει το στοιχειό του Haunted.' },
  shrine: { name: 'Shrine', merit: true, pop: 24, unlock: 70, build: 44, max: 3, stat: 'soc', draw: 1, fx: { magic: 0.15 }, desc: 'Κάθε τελεία: +15% χιόνι από το Μαγικό Εργαστήριο.' },
  holy: { name: 'Holy Ground', merit: true, pop: 26, unlock: 80, build: 50, max: 1, seats: 0, once: true, draw: 0, fx: { holy: 1 }, desc: 'Μια φορά τη μέρα, οι πιστοί σου σβήνουν όλα τα περιστατικά του σπιτιού.' },
  furcus: { name: 'Furcus', merit: true, pop: 28, unlock: 90, build: 56, max: 3, need: 3, seats: 0, draw: 0, fx: { magic: 0.1 }, desc: 'Το σπίτι πατάει σε φλέβα της γης: κάθε τελεία +10% χιόνι από το Μαγικό Εργαστήριο.' },
};
// The Haven rating: floors it may have; pop + snow (permille of S) to raise it.
// scale: S grows this many times when the rating is raised (all output and all prices with it)
const HAVEN = [null, { floors: 4 }, { floors: 7, pop: 8, cost: 60, scale: 2 }, { floors: 10, pop: 18, cost: 150, scale: 2.5 }];
// Haven Flaws: take one for snow now (pay, permille of S per dot); buy it off for BUYOFF times that.
// fx as the merits'; raid = the hourly odds of losing a quarter of one store; rent = the share of
// collected snow the landlord takes.
const FLAWS = {
  creepy: { name: 'Creepy', max: 1, pay: 12, fx: { happy: -12 }, desc: 'Το σπίτι ανατριχιάζει: -12 κέφι σε όλους.' },
  haunted: { name: 'Haunted', max: 3, pay: 15, fx: { haunt: 0.25 }, desc: 'Κάτι στοιχειώνει το σπίτι: κάθε τελεία +25% περιστατικά (το Warding το διώχνει).' },
  compromised: { name: 'Compromised', max: 2, pay: 20, fx: { raid: 0.06 }, desc: 'Σε λίστα παρακολούθησης: κάθε τελεία 6% την ώρα να χαθεί το ένα τέταρτο μιας αποθήκης (το Security System το μειώνει).' },
  shared: { name: 'Shared', max: 2, pay: 20, fx: { rent: 0.1 }, desc: 'Ο σπιτονοικοκύρης παίρνει 10% ανά τελεία από το χιόνι που μαζεύεις.' },
};
const BUYOFF = 1.5;
const TYPE_IDS = Object.keys(TYPES);
const STARTER = ['hatch', 'dorm', 'power', 'water', 'food'];
// a new house: a dorm by the lift and the hatch beside it; everything else is built
const START = [['dorm', 0, 0], ['hatch', 0, 1]];

const COLS = 3;                  // a floor is three slots wide
const MAX_FLOORS = 10;
const MAX_LVL = 3;
const LVL_OUT = [0, 1, 1.6, 2.3];  // output by level
const LVL_BEDS = [0, 1, 1.5, 2];   // beds and storage by level
const LVL_DRAW = [0, 1, 1.25, 1.5, 1.75, 2];
const UPGRADE = [0, 0, 1.2, 2.5, 4, 6];  // to that level: x the build price x width
const MERGE_BONUS = [0, 1, 1.1, 1.25]; // a merged room works a little better than its parts
const SEATS = 2;                 // residents per slot of width (a Cell: per dot)
const STOCK_H = 1.5;             // a room holds this many hours of its output; then it waits for a tap
const STOCK_SNOW_H = 8;          // snow rooms hold a night's worth, so the house earns while the player sleeps
const STORE_BASE = 30;           // every supply's store, plus STORE_PER_BED per bed and the storage rooms
const STORE_PER_BED = 6;
const EAT = 0.6;                 // food (or blood) and water each resident takes an hour
const VAMP_FALLBACK = 2;         // a vampire with no blood eats this much food instead
const GLENTI_FEE = 6;            // a γλέντι in a room: permille of S per slot of its width
const GLENTI_H = 2;              // it lasts this many hours
const GLENTI_HAPPY = 25;         // and lifts everyone in the room by this much
// Mood (0-100) is part of the work: 0 works x0.85 and stirs x1.3 the trouble, 50 is plain,
// 100 works x1.15 with x0.7 the trouble.
const moodWork = (h) => 0.85 + 0.3 * (h / 100);
const moodChaos = (h) => 1.3 - 0.6 * (h / 100);
// More than this long since the last settle = the player was away: a shortage that builds up meanwhile
// cannot send anyone out of the gate (it is held at half a leave, so they have time to fix it).
const AWAY_H = 1;
const LEAVE_H = 4;               // a shortage this long sends the least happy hungry resident away
const DT_H = 2 / 60;             // the integrator's step
const OFFLINE_CAP_H = 12;
const HOUR = 3600e3;

// The gate: a knock every so often (Postern: sooner), the visitor waits a while, pays less
const GATE_OFF = 0.3;
const GATE_MIN = 18;
const GATE_FLOOR = 6;
const GATE_WAIT = 25;            // minutes
const UNION_DISCOUNT = 0.25;     // union members pay this much less to let someone in

const RUSH_BASE = 0.15;          // a rush's chance of an incident, +RUSH_STEP for each rush in the last RUSH_WINDOW
const RUSH_STEP = 0.12;
const RUSH_WINDOW = 0.5 * HOUR;
const RUSH_KEEP = 20;            // newest rushes kept per room: RUSH_STEP * 20 is far past the 0.9 cap
const RISK_DIV = 150;            // an hour's chaos points -> the chance an incident breaks out that hour
const RISK_MAX = 0.15;
const INC_HP = 10;               // an incident's toughness per slot of width (resident-minutes at skill 5)
const TAP_HP = 0.5;              // what one tap on an incident takes off
const TAPS_PER_S = 6;
const PARTY_CHAOS = 1.5;         // during the strike everyone is inside

const LIKE_MULT = 1.5;           // the room type a creature likes pays them this much more
const FRIEND_BONUS = 0.2;        // per friend in the room, at most FRIEND_MAX of them
const FRIEND_MAX = 2;
const BEEF_CHAOS = 0.6;          // each beef a creature has in its room adds this to its own chaos
const DAMAGE = 1.3;
const MAX_BOOST = 3.5;           // a resident's own multipliers (room, friends, auras, kin, gold, pair) stop here
const KIN_MAX = 0.5;
const GOLD = 2;
const LEECH_GAIN = 1.5;
const HUMBLE = 0.5;
const TRAIN_RATE = 0.25;         // dots an hour in a training room, at one dot of the room (5 at most)

const DAILY_REWARD = 12;         // permille of S per objective
const KIOSK = [8, 24];           // the kiosk's gift once a day: permille of S, somewhere in this range
const NEWS_KEEP = 14;

// The old wings the cast still speaks of (`likes`, `only`), as room types.
const LIKE_TYPE = { forge: 'power', yard: 'machine', cellar: 'fuel', hall: 'food', tower: 'magic' };
const WING_TYPES = {
  forge: ['power', 'nuclear', 'fuel', 'machineshop', 'armory'],
  yard: ['water', 'machine', 'storage'],
  cellar: ['fuel', 'blood', 'storage', 'surgery'],
  hall: ['food', 'business', 'luxury', 'library', 'shrine'],
  tower: ['magic', 'library', 'machine', 'lab', 'shrine'],
};
const allowed = (c, type) => type === 'dorm' || !!TYPES[type]?.cell || !c.only || c.only.some((w) => WING_TYPES[w]?.includes(type));
const likedType = (c) => (c.likes ? LIKE_TYPE[c.likes] : null);

// ── Attributes: Physical, Social, Mental at 1-5 dots, as on a V5 sheet ──
// Set by hand for every resident, to fit who they are (Scrooge counts, he does not lift; Ares
// fights; Odysseus out-thinks everyone). Written Physical, Social, Mental. The room a resident
// likes wants one of its best attributes (a test checks). Training (Library, Machine Shop,
// Luxury) adds dots up to 5.
const PSM = {
  // the first cast
  minotaur: 511, sisyphus: 423, cyclops: 511, hephaestus: 514, ares: 521, athena: 345, poseidon: 433, dionysus: 252,
  satyr: 231, nymph: 133, medusa: 514, hades: 335, demeter: 343, cerberus: 511, helios: 433, vrykolakas: 422,
  nosferatu: 314, toreador: 153, brujah: 532, tremere: 135, werewolf: 512, mage: 125, santa: 353, elf: 223,
  kallikantzaros: 311, krampus: 522, snowman: 221, priest: 143,
  // Olympus and the myths
  zeus: 554, hera: 254, hermes: 354, apollo: 454, artemis: 424, aphrodite: 152, persephone: 343, pan: 332,
  centaur: 524, harpy: 211, siren: 153, pegasus: 423, chimera: 511, hydra: 512, sphinx: 335, talos: 512,
  argus: 315, prometheus: 435, atlas: 524, tantalus: 232, icarus: 322, daedalus: 225, narcissus: 241, echo: 132,
  orpheus: 253, charon: 313, hecate: 235, eros: 252, nike: 442, morpheus: 124, empusa: 342,
  // vampires
  ventrue: 254, gangrel: 513, malkavian: 225, lasombra: 344, ministry: 253, hecata: 235, ravnos: 243, salubri: 235,
  tzimisce: 425, caitiff: 322, thinblood: 124,
  // beasts, the dead and the wise
  witch: 225, hunter: 424, alchemist: 225, necromancer: 225, golem: 511, ghost: 123, zombie: 411, mummy: 422,
  banshee: 143, yeti: 522, troll: 511, dragon: 535,
  // Christmas from everywhere
  reindeer: 422, melomakarono: 131, kourabies: 131, firtree: 131, angel: 253, melchior: 234, gaspar: 234, balthazar: 234,
  befana: 234, dedmoroz: 344, snegurochka: 243, joulupukki: 342, yulecat: 412, gryla: 512, candlethief: 312, marilwyd: 232,
  perchta: 324, nutcracker: 411, toysoldier: 312, scrooge: 114,
  // Greek folklore
  neraida: 253, telonio: 223, aeriko: 124, strigla: 224, koutsavlos: 331, lamia: 332, drakos: 521, vrontisas: 412,
  // heroes and the rest of the myths
  heracles: 532, odysseus: 345, penelope: 145, circe: 145, perseus: 433, gorgons: 512, tiresias: 125, graeae: 114,
  kronos: 534, eris: 243, hypnos: 123, thanatos: 414, nemesis: 424, midas: 142, arachne: 225, asclepius: 235,
  scylla: 512, charybdis: 511, typhon: 523, moirai: 125, pandora: 243, theseus: 543, achilles: 532, digenis: 533,
  gorgona: 344, karagiozis: 153, hatziavatis: 142, veligekas: 521, baboulas: 422, stoicheio: 314, mora: 214, vasilopita: 141,
  babayaga: 325,
  // vampires of the world
  banuhaqim: 424, baali: 244, ghoul: 322, inquisitor: 334, dhampir: 523, lilith: 355, jiangshi: 411, strigoi: 322,
  upir: 312, adze: 112, aswang: 232, manananggal: 423, chupacabra: 411, baobhansith: 253, vetala: 235, impundulu: 432,
  draugr: 512, camazotz: 512, count: 454,
  // the two elf sorcerers
  evander: 445, halanor: 345,
};
const DOTS = new Map(CREATURES.map((c) => {
  if (!/^[1-5]{3}$/.test(String(PSM[c.id]))) throw new Error(`snowElysium: no Physical/Social/Mental for ${c.id}`);
  const [phys, soc, men] = String(PSM[c.id]).split('').map(Number);
  return [c.id, { phys, soc, men }];
}));
const skill = (ely, id, k) => Math.min(5, (DOTS.get(id)?.[k] || 1) + Math.floor(ely.who?.[id]?.tr?.[k] || 0));
const dotsOf = (ely, id) => Object.fromEntries(STATS.map((k) => [k, skill(ely, id, k)]));

// ── One special ability each: the 70 with one keep it; the rest get one from their tags or kind.
// brave = fights incidents that many times harder; frugal = eats and drinks that share; quick =
// trains that many times faster. Everything else is an ability the crew already knows.
const ABILITIES = ['alone', 'pigs', 'eats', 'needs', 'near', 'night', 'mimic', 'golden', 'pair', 'kin', 'wingWork', 'humble', 'leech',
  'stir', 'fated', 'partyChaos', 'hush', 'wingChaos', 'thrift', 'brave', 'frugal', 'quick'];
const TAG_GIFT = {
  holy: { wingChaos: -0.25 }, healer: { wingChaos: -0.25 }, giant: { brave: 2 }, hero: { brave: 2 }, werewolf: { brave: 2 }, hunter: { brave: 2 },
  beast: { brave: 2 }, undead: { frugal: 0.5 }, cold: { frugal: 0.5 }, magic: { quick: 2 }, magi: { quick: 2 }, fey: { wingWork: 0.15 },
  sweet: { wingWork: 0.15 }, olympian: { wingWork: 0.1 }, goblin: { thrift: 0.85 }, elf: { thrift: 0.85 }, sea: { wingChaos: -0.2 },
};
const KIND_GIFT = {
  greek: [{ wingWork: 0.1 }, { brave: 2 }, { quick: 2 }],
  vampire: [{ frugal: 0.5 }, { wingWork: 0.1 }, { quick: 2 }],
  beast: [{ brave: 2 }, { wingChaos: -0.2 }],
  xmas: [{ wingWork: 0.15 }, { thrift: 0.85 }, { frugal: 0.5 }],
  folk: [{ thrift: 0.85 }, { wingChaos: -0.2 }, { frugal: 0.5 }],
};
for (const c of CREATURES) {
  if (ABILITIES.some((k) => c[k] != null)) continue;
  const t = (c.tags || []).find((x) => TAG_GIFT[x]);
  const pool = KIND_GIFT[c.kind] || KIND_GIFT.folk;
  Object.assign(c, t ? TAG_GIFT[t] : pool[hash(`${c.id}:gift`) % pool.length]);
}

// ── The tier list: dots, the best dot, what the ability is worth, minus trouble ──
const AB_WORTH = {
  golden: 4, mimic: 3, kin: 3, leech: 1.5, pair: 1, fated: 1, hush: 1, thrift: 1, brave: 1, frugal: 1, quick: 1,
  wingWork: (v) => v * 15, wingChaos: (v) => -v * 5,
  alone: -1, humble: -1, partyChaos: -1, needs: -2, near: -2, night: -2, eats: -2, stir: -2, pigs: -3,
};
const RANKS = ['S', 'A', 'B', 'C', 'D'];
const RANK_SHARE = [0.1, 0.3, 0.6, 0.85, 1];          // cumulative share of the cast in each tier
const RANK_FEE = { S: 60, A: 40, B: 26, C: 16, D: 9 }; // permille of S to hire
const worthOf = (c) => {
  const d = DOTS.get(c.id);
  let x = d.phys + d.soc + d.men + 0.5 * Math.max(d.phys, d.soc, d.men) - 0.4 * c.chaos - (c.only ? 1 : 0) - 2 * ((c.beds || 1) - 1);
  for (const k of ABILITIES) if (c[k] != null) x += typeof AB_WORTH[k] === 'function' ? AB_WORTH[k](c[k]) : AB_WORTH[k] || 0;
  return x;
};
const RANK = new Map(CREATURES.slice().sort((a, b) => worthOf(b) - worthOf(a) || (a.id < b.id ? -1 : 1))
  .map((c, i, all) => [c.id, RANKS[RANK_SHARE.findIndex((q) => i < q * all.length)]]));
const isVamp = (c) => c.kind === 'vampire' || !!c.tags?.includes('vampire');

// ── The house ──
const BY_ROOM = (ely) => new Map(ely.rooms.map((r) => [r.id, r]));
const founded = (ely) => !!ely && ely.v === 2 && Number.isFinite(ely.S) && Array.isArray(ely.rooms);
const housed = (ely) => Object.keys(ely.who);
const pop = (ely) => housed(ely).reduce((s, id) => s + (BY_ID.get(id)?.beds || 1), 0); // the Manananggal takes two beds
const bedsOf = (r) => (r.type === 'dorm' ? Math.round(TYPES.dorm.beds * r.w * LVL_BEDS[r.lvl]) : 0);
const beds = (ely) => ely.rooms.reduce((s, r) => s + bedsOf(r), 0);
const storeCap = (ely) => STORE_BASE + STORE_PER_BED * beds(ely)
  + ely.rooms.reduce((s, r) => s + (r.type === 'storage' ? TYPES.storage.store * r.w * LVL_BEDS[r.lvl] : 0), 0);
const crewOf = (ely, room) => housed(ely).filter((id) => ely.who[id].r === room.id);
const maxLvl = (type) => TYPES[type].max ?? MAX_LVL;
const seatsOf = (r) => (TYPES[r.type].cell ? SEATS * r.lvl : r.type === 'dorm' || TYPES[r.type].seats === 0 ? 0 : SEATS * r.w);
const mergeable = (type) => !TYPES[type].merit || !!TYPES[type].makes;
const freeAt = (ely, f, x) => !ely.rooms.some((r) => r.f === f && x >= r.x && x < r.x + r.w);
// The lift runs down the left of the Haven: a room joins the floor at the lift or right beside
// another room, so every floor is one unbroken row out from the shaft.
const reached = (ely, f, x) => x === 0 || !freeAt(ely, f, x - 1);
const twinOf = (ely, r) => ely.rooms.find((o) => o !== r && o.f === r.f && o.type === r.type && o.lvl === r.lvl
  && (o.x + o.w === r.x || r.x + r.w === o.x) && o.w + r.w <= COLS);
const countOf = (ely, type) => ely.rooms.filter((r) => r.type === type).length;
// Machine Shop: building and upgrading cost less (at most half off)
const thriftAll = (ely) => 1 - Math.min(0.5, fxOf(ely).build);
// Rooms and residents cost PRICE_K times their listed permille of S. The house starts with 5% of the
// player's snow (20 S), so at x1 nothing was ever scarce; at x2 the first ten hours spend most of that
// wallet, and a careful weekend still nets ~+28 S (scripts/elysium_sim.js). At x4 and up the sim player
// ends poorer than they began: do not go higher.
const PRICE_K = 2;
const buildCost = (ely, type) => Math.ceil(PRICE_K * ely.S * (TYPES[type].build / 1000) * (1 + 0.3 * countOf(ely, type)) * thriftAll(ely));
const unlockCost = (ely, type) => Math.ceil(PRICE_K * ely.S * (TYPES[type].unlock / 1000));
const upgradeCost = (ely, r) => (r.lvl >= maxLvl(r.type) ? null
  : Math.ceil(PRICE_K * ely.S * (TYPES[r.type].build / 1000) * UPGRADE[r.lvl + 1] * r.w * thriftOf(ely, r) * thriftAll(ely)));
const rankOf = (id) => RANK.get(id) || 'C';
const feeOf = (ely, id, union, gate = false) => Math.ceil(PRICE_K * ely.S * (RANK_FEE[rankOf(id)] / 1000) * (union ? 1 - UNION_DISCOUNT : 1) * (gate ? 1 - GATE_OFF : 1));
const havenCost = (ely) => (HAVEN[ely.haven + 1] ? Math.ceil(ely.S * (HAVEN[ely.haven + 1].cost / 1000)) : null);
const flawPay = (ely, k) => Math.floor(ely.S * (FLAWS[k].pay / 1000));
// What the Haven merits (and flaws) add up to, house-wide. A merit with seats counts by its best
// resident's dots / 3 (at most 1.5; empty: nothing); one without seats just works; an incident stops it.
const FX_KEYS = ['risk', 'guard', 'build', 'tap', 'out', 'happy', 'rush', 'gate', 'snow', 'blood', 'ward', 'magic', 'holy', 'haunt', 'raid', 'rent'];
// Families: when enough of one live in the Haven at once (working or resting), the whole Haven
// gets their bonus, an fx like a merit's. Members may sit in more than one family.
const SETS = [
  { id: 'magi', name: 'Οι Τρεις Μάγοι', of: ['melchior', 'gaspar', 'balthazar'], need: 3, fx: { build: 0.1 } },
  { id: 'olympus', name: 'Το Δωδεκάθεο', of: ['zeus', 'hera', 'poseidon', 'demeter', 'athena', 'apollo', 'artemis', 'ares', 'aphrodite', 'hephaestus', 'hermes', 'dionysus'], need: 6, fx: { out: 0.1 } },
  { id: 'gorgons', name: 'Οι τρεις Γοργόνες', of: ['medusa', 'gorgons'], need: 2, fx: { risk: -0.1 } },
  { id: 'heroes', name: 'Οι Ήρωες', of: ['heracles', 'odysseus', 'perseus', 'theseus', 'achilles', 'digenis'], need: 3, fx: { tap: 0.5 } },
  { id: 'underworld', name: 'Ο Κάτω Κόσμος', of: ['hades', 'persephone', 'cerberus', 'charon', 'thanatos', 'hypnos', 'hecate'], need: 4, fx: { magic: 0.15 } },
  { id: 'clans', name: 'Το Conclave', of: ['tremere', 'ventrue', 'brujah', 'nosferatu', 'toreador', 'malkavian', 'gangrel', 'lasombra', 'ministry', 'hecata', 'salubri', 'tzimisce', 'banuhaqim', 'ravnos'], need: 7, fx: { blood: 0.25 } },
  { id: 'world', name: 'Βρικόλακες του Κόσμου', of: ['vrykolakas', 'empusa', 'lilith', 'jiangshi', 'strigoi', 'upir', 'adze', 'aswang', 'manananggal', 'chupacabra', 'baobhansith', 'vetala', 'impundulu', 'draugr', 'camazotz', 'count'], need: 5, fx: { blood: 0.15 } },
  { id: 'givers', name: 'Όσοι Φέρνουν Δώρα', of: ['santa', 'dedmoroz', 'snegurochka', 'befana', 'joulupukki'], need: 3, fx: { snow: 0.1 } },
  { id: 'sweets', name: 'Το Γιορτινό Τραπέζι', of: ['melomakarono', 'kourabies', 'vasilopita'], need: 3, fx: { happy: 10 } },
  { id: 'berdes', name: 'Ο Μπερντές', of: ['karagiozis', 'hatziavatis', 'veligekas'], need: 3, fx: { gate: 0.25 } },
  { id: 'hunters', name: 'Οι Κυνηγοί', of: ['hunter', 'inquisitor', 'artemis', 'dhampir'], need: 2, fx: { guard: 0.3 } },
  { id: 'giants', name: 'Οι Γίγαντες', of: ['cyclops', 'talos', 'atlas', 'golem', 'troll', 'kronos', 'typhon', 'gryla', 'yeti', 'drakos'], need: 3, fx: { build: 0.08 } },
  { id: 'goblins', name: 'Τα Καλικαντζαρικά', of: ['kallikantzaros', 'koutsavlos', 'candlethief', 'telonio'], need: 3, fx: { rush: -0.05 } },
];
const setsOf = (ely) => {
  const home = new Set(Object.keys(ely.who));
  return SETS.map((x) => { const have = x.of.filter((id) => home.has(id)); return { ...x, have, on: have.length >= x.need }; });
};
function fxOf(ely) {
  const fx = Object.fromEntries(FX_KEYS.map((k) => [k, 0]));
  for (const r of ely.rooms) {
    const T = TYPES[r.type];
    if (!T.fx || r.inc) continue;
    let f = 1;
    if (T.seats !== 0 && T.stat) f = Math.min(1.5, Math.max(0, ...crewOf(ely, r).map((id) => skill(ely, id, T.stat))) / 3);
    for (const [k, v] of Object.entries(T.fx)) fx[k] += v * r.lvl * f;
  }
  for (const [k, n] of Object.entries(ely.flaws || {})) for (const [fk, v] of Object.entries(FLAWS[k].fx)) fx[fk] += v * n;
  for (const x of setsOf(ely)) if (x.on) for (const [k, v] of Object.entries(x.fx)) fx[k] += v;
  return fx;
}
const goldBy = (ely, id) => {
  const r = ely.who[id]?.r;
  if (!r) return null;
  return crewOf(ely, { id: r }).map((x) => BY_ID.get(x)).find((o) => o.id !== id && o.golden) || null;
};
// rooms side by side on a floor, or one over the other
const touching = (a, b) => (a.f === b.f && (a.x + a.w === b.x || b.x + b.w === a.x))
  || (Math.abs(a.f - b.f) === 1 && a.x < b.x + b.w && b.x < a.x + a.w);

function emptyHouse(S, now, seed) {
  const ely = {
    v: 2, S, seed: String(seed), t0: now, at: now, n: 0, rooms: [], next: 1, who: {}, haven: 1, flaws: {},
    res: { power: 20, water: 20, food: 20, fuel: 0, blood: 0 }, unlocked: [...STARTER], short: 0,
    gate: { k: 0, next: now, id: null, until: 0 }, inc: 0, earned: 0, spent: 0, news: [], daily: null, holy: null,
  };
  START.forEach(([type, f, x]) => addRoom(ely, type, f, x));
  return ely;
}
function addRoom(ely, type, f, x) {
  const r = { id: `r${ely.next}`, type, f, x, w: 1, lvl: TYPES[type].min || 1, stock: 0, rush: [], inc: null };
  ely.next += 1;
  ely.rooms.push(r);
  return r;
}
// Everything is counted: ely.st (the house), room.made / room.incs, who[id].h / .made / .fought.
const bump = (ely, k, by = 1) => { ely.st ||= {}; ely.st[k] = (ely.st[k] || 0) + by; };
// Moments for Admin > Snow > Haven stats: ely.ev holds [kind, ref, amount, at_ms] until the route
// writes them to snow_events and deletes it (never saved in stats.ely). A beef, friendship, pair or
// family is noted once per house (ely.seen), at the game time it began.
const note = (ely, t, k, ref = null, n = null) => { (ely.ev ||= []).push([k, ref, n, t]); };
const once = (ely, t, key, k, ref) => { ely.seen ||= {}; if (!ely.seen[key]) { ely.seen[key] = 1; note(ely, t, k, ref); } };
function track(ely, t, crews) {
  for (const cr of crews.values()) {
    for (const b of cr.beefs) once(ely, t, `b:${b.a}~${b.b}`, 'ely_beef', `${b.a}~${b.b}`);
    for (const f of cr.friends) once(ely, t, `f:${f.a}~${f.b}`, 'ely_friend', `${f.a}~${f.b}`);
  }
  for (const [id, w] of Object.entries(ely.who)) {
    const p = BY_ID.get(id)?.pair;
    if (p && w.r && ely.who[p.with]?.r === w.r) once(ely, t, `p:${[id, p.with].sort().join('~')}`, 'ely_pair', [id, p.with].sort().join('~'));
  }
  for (const x of setsOf(ely)) if (x.on) once(ely, t, `s:${x.id}`, 'ely_set', x.id);
  const full = beds(ely) > 0 && pop(ely) >= beds(ely);
  if (full && !ely.full) { note(ely, t, 'ely_full', null, pop(ely)); bump(ely, 'full'); }
  ely.full = full;
}
const say = (ely, t, k, text) => { ely.news.unshift({ t, k, text }); ely.news.length = Math.min(ely.news.length, NEWS_KEEP); };

// ── The crew: who works how well in each room (the old abilities, one field each) ──
// For every room, in this order:
//   1. who stands still: alone (roommates turn to stone unless `immune`), pigs, eats (the weakest
//      roommate is swallowed), needs (a roommate), near (someone in a room touching this one),
//      night (works only during the strike party)
//   2. kin: every resident of a tag anywhere in the house works better
//   3. each resident's work: its skill for the room (mimic copies the best roommate's), then the
//      liked room, friends, wingWork auras, kin, golden, pair; capped at MAX_BOOST; the strike pay
//      share for all but the night folk
//   4. transfers: humble (the top earner halves), leech
//   5. chaos (incident risk): chaos, beefs (stir, fated), partyChaos, hush, then wingChaos
// `at` = { party, pay }.
function crew(ely, at = {}) {
  const party = !!at.party;
  const pay = at.pay ?? 1;
  const fx = fxOf(ely);
  const rooms = ely.rooms.map((room) => ({ room, cs: crewOf(ely, room).map((id) => BY_ID.get(id)) }));
  for (const r of rooms) {
    const { cs } = r;
    r.still = cs.map(() => null);
    const stop = (j, why, by = null) => { if (!r.still[j]) r.still[j] = { id: cs[j].id, why, by }; };
    cs.forEach((c, i) => {
      cs.forEach((o, j) => {
        if (j === i) return;
        if (c.alone && !o.immune?.includes(c.id)) stop(j, 'stone', c.id);
        if (c.pigs) stop(j, 'pig', c.id);
      });
      if (c.eats) {
        const prey = cs.map((o, j) => [o, j]).filter(([o, j]) => j !== i && !o.bound && !o.eats)
          .sort(([a], [b]) => a.work - b.work || (a.id < b.id ? -1 : 1))[0];
        if (prey) stop(prey[1], 'eaten', c.id);
      }
    });
    cs.forEach((c, i) => {
      if (c.needs && !cs.some((o, j) => j !== i && matches(c.needs, o))) stop(i, 'needs', c.needs);
      if (c.near && !rooms.some((o) => o !== r && touching(o.room, r.room) && o.cs.some((x) => matches(c.near, x)))) stop(i, 'near', c.near);
      if (c.night && !party) stop(i, 'night');
    });
  }
  const kin = new Map();
  for (const r of rooms) {
    r.cs.forEach((c, i) => {
      if (!c.kin || r.still[i]) return;
      for (const r2 of rooms) for (const o of r2.cs) if (o !== c && matches(c.kin.tag, o)) kin.set(o.id, Math.min(KIN_MAX, (kin.get(o.id) || 0) + c.kin.v));
    });
  }
  const out = new Map();
  for (const { room, cs, still } of rooms) {
    const T = TYPES[room.type];
    const on = (j) => !still[j];
    const gone = (j) => still[j] && (still[j].why === 'pig' || still[j].why === 'eaten');
    const fated = cs.some((c, j) => c.fated && !gone(j));
    const rel = (i, list) => (fated ? [] : cs.filter((o, j) => j !== i && !gone(j) && rulesOf(list, cs[i], o)));
    const stir = 1 + cs.reduce((s, c, j) => s + (on(j) && c.stir ? c.stir : 0), 0);
    const beefs = [];
    const friends = [];
    const sk = (c) => (T.stat ? skill(ely, c.id, T.stat) : 3);
    if (T.cell) { // locked up: no work, no quarrels, no trouble, not happy about it
      out.set(room.id, { each: cs.map((c) => ({ id: c.id, work: 0, chaos: 0, happy: 30 })), work: 0, workers: 0, chaos: 0, beefs: [], friends: [], still: [] });
      continue;
    }
    const each = cs.map((c, i) => {
      const mates = gone(i) ? [] : rel(i, FRIEND);
      const feuds = gone(i) ? [] : rel(i, SOFT);
      for (const o of feuds) if (c.id < o.id) beefs.push({ a: c.id, b: o.id, why: rulesOf(SOFT, c, o).why });
      for (const o of mates) if (c.id < o.id) friends.push({ a: c.id, b: o.id, why: rulesOf(FRIEND, c, o).why });
      const hushed = cs.some((h, j) => j !== i && on(j) && h.hush && matches(h.hush, c));
      // mood 0..100: the room it likes, friends, quarrels, the merits, a γλέντι (it also decides who leaves first)
      const happy = Math.max(0, Math.min(100, 50 + (likedType(c) === room.type ? 25 : 0) + 12 * Math.min(2, mates.length) - 18 * feuds.length
        + (T.stat ? (sk(c) - 3) * 6 : 0) - (still[i] ? 20 : 0) + fx.happy + (room.glenti > at.t ? GLENTI_HAPPY : 0)));
      const chaos = gone(i) || hushed ? 0 : DAMAGE * c.chaos * (1 + BEEF_CHAOS * stir * feuds.length) * (party && c.partyChaos ? c.partyChaos : 1) * moodChaos(happy);
      if (!on(i)) return { id: c.id, work: 0, chaos, happy };
      const aura = cs.reduce((s, o, j) => s + (j === i || !on(j) ? 0 : o.wingWork || 0), 0) + (kin.get(c.id) || 0);
      const base = c.mimic ? Math.max(sk(c), ...cs.filter((o, j) => j !== i && on(j) && !o.mimic).map(sk)) : sk(c);
      const boost = (likedType(c) === room.type ? LIKE_MULT : 1) * (1 + FRIEND_BONUS * Math.min(FRIEND_MAX, mates.length)) * Math.max(0.3, 1 + aura)
        * (cs.some((o, j) => j !== i && on(j) && o.golden) ? GOLD : 1)
        * (c.pair && cs.some((o, j) => o.id === c.pair.with && !gone(j)) ? c.pair.work : 1);
      return { id: c.id, work: (base / 3) * Math.min(MAX_BOOST, boost) * moodWork(happy) * (c.night ? 1 : pay), chaos, happy };
    });
    if (cs.some((c, j) => c.humble && on(j))) {
      const top = each.map((o, j) => [o.work, j]).filter(([, j]) => !cs[j].humble).sort((a, b) => b[0] - a[0])[0];
      if (top && top[0] > 0) each[top[1]].work *= HUMBLE;
    }
    cs.forEach((c, i) => {
      if (!c.leech || !on(i)) return;
      cs.forEach((o, j) => {
        if (j === i || !on(j) || o.leech || (c.leech.of && !matches(c.leech.of, o))) return;
        const take = each[j].work * c.leech.v;
        each[j].work -= take;
        each[i].work += take * LEECH_GAIN;
      });
    });
    const present = cs.filter((_, j) => !gone(j));
    const chaos = each.reduce((s, o) => s + o.chaos, 0) * Math.max(0.3, 1 + present.reduce((s, c) => s + (c.wingChaos || 0), 0));
    out.set(room.id, {
      each, work: each.reduce((s, o) => s + o.work, 0), workers: each.filter((o) => o.work > 0).length,
      chaos, beefs, friends, still: still.filter(Boolean),
    });
  }
  return out;
}
const thriftOf = (ely, r) => {
  const cs = crewOf(ely, r).map((id) => BY_ID.get(id));
  let x = 1;
  for (const c of cs) {
    if (c.thrift) x *= c.thrift;
    if (c.pair && c.id < c.pair.with && cs.some((o) => o.id === c.pair.with)) x *= c.pair.repair;
  }
  return x;
};

// What a room makes an hour with its crew (units; snow in permille of S), before power and supplies.
// fx: the merits (Location for all; Laboratory for the Χιονομηχανή; Shrine and Furcus for magic;
// Surgery for blood).
const boostOf = (r, fx) => 1 + (fx ? fx.out + (r.type === 'machine' ? fx.snow : 0) + (r.type === 'magic' ? fx.magic : 0) + (r.type === 'blood' ? fx.blood : 0) : 0);
const rateOf = (r, cr, fx = null) => {
  const T = TYPES[r.type];
  if (!T.makes || !cr) return 0;
  return T.rate * cr.work * LVL_OUT[Math.min(3, r.lvl)] * MERGE_BONUS[r.w] * boostOf(r, fx);
};
const capOf = (r, cr, fx = null) => (TYPES[r.type].makes === 'snow' ? Math.max(1, rateOf(r, cr, fx) * STOCK_SNOW_H) : Math.max(2, rateOf(r, cr, fx) * STOCK_H));
const drawOf = (r, cr, anyone = true) => ((r.type === 'dorm' ? anyone : TYPES[r.type].seats === 0 || (cr?.each?.length || 0) > 0) ? (TYPES[r.type].draw || 0) * r.w * LVL_DRAW[r.lvl] : 0);
// The odds of an incident this hour: the crew's chaos, times Security System / Business / Haunted /
// Warding (which also calms the magic room and the reactor).
const riskMult = (r, fx) => {
  if (!fx) return 1;
  const spirit = r.type === 'magic' || r.type === 'nuclear' ? fx.haunt - fx.ward : Math.max(0, fx.haunt - fx.ward);
  return Math.max(0.2, 1 + fx.risk + spirit);
};
const riskOf = (cr, at = {}, r = null, fx = null) => Math.min(RISK_MAX, (1 - Math.exp(-((cr?.chaos || 0) * (at.party ? PARTY_CHAOS : 1)) / RISK_DIV)) * (r ? riskMult(r, fx) : 1));
const rushRisk = (r, cr, at, fx, now) => Math.max(0.03, Math.min(0.9, RUSH_BASE + RUSH_STEP * (r.rush || []).filter((t) => now - t < RUSH_WINDOW).length + riskOf(cr, at, r, fx) / 2 + (fx?.rush || 0)));

// The union's pay share is for the Helpers on the street. A Haven is their strike HQ: its residents
// never drop below this share, whatever the union turnout (a quiet union must not stop every house
// for a whole day).
const STRIKE_FLOOR = 0.5;
const strikePay = (strike) => Math.max(STRIKE_FLOOR, Number(strike?.pay) || 0);

// What a strike moment means to the house: { party, pay }.
const momentAt = (strike, t) => {
  const on = !!strike && t >= strike.from_ms && t < strike.until_ms;
  return { party: on, pay: on ? strikePay(strike) : 1, t };
};
const isOpen = (strike, now) => !!strike && now >= strike.open_ms && now < (strike.close_ms ?? strike.until_ms);

// ── The day's objectives (Athens day) ──
const GOALS = {
  collect: { n: 12, text: 'Μάζεψε από 12 δωμάτια' },
  snow: { n: 5, text: 'Μάζεψε χιόνι 5 φορές από τις μηχανές', needs: 'machine' },
  rush: { n: 3, text: 'Κάνε 3 Rush' },
  fight: { n: 2, text: 'Σταμάτα 2 περιστατικά' },
  admit: { n: 2, text: 'Βάλε 2 νέους ένοικους' },
  build: { n: 1, text: 'Χτίσε ή αναβάθμισε ένα δωμάτιο' },
  merge: { n: 1, text: 'Ένωσε δύο δωμάτια' },
};
const athensDay = (t) => new Date(t + 2 * HOUR).toISOString().slice(0, 10);
function daily(ely, now) {
  const day = athensDay(now);
  if (ely.daily?.day === day) return ely.daily;
  const pool = Object.keys(GOALS).filter((k) => !GOALS[k].needs || ely.unlocked.includes(GOALS[k].needs));
  const pick = [];
  for (let i = 0; pick.length < 3 && i < 50; i += 1) {
    const k = pool[Math.floor(roll(ely.seed, 'day', day, i) * pool.length)];
    if (!pick.includes(k)) pick.push(k);
  }
  ely.daily = { day, goals: pick.map((k) => ({ k, got: 0, paid: false })) };
  return ely.daily;
}
const count = (ely, now, k, by = 1) => { for (const g of daily(ely, now).goals) if (g.k === k) g.got += by; };

// ── Moving the house forward ──
// Take `want` of a supply: from the store first, then straight out of the rooms that make it
// (residents fetch it themselves rather than go without). Returns what was found.
function pull(ely, res, want) {
  if (want <= 0) return 0;
  let got = Math.min(want, ely.res[res]);
  ely.res[res] -= got;
  for (const r of ely.rooms) {
    if (got >= want) break;
    if (TYPES[r.type].makes !== res || r.stock <= 0) continue;
    const take = Math.min(r.stock, want - got);
    r.stock -= take;
    got += take;
  }
  return got;
}

// The visitor at the gate: someone not housed who could come in (seeded by the knock's number).
function visitor(ely, k) {
  const inside = housed(ely).map((id) => BY_ID.get(id));
  const ok = CREATURES.filter((c) => !ely.who[c.id] && !inside.some((o) => rulesOf(HARD, c, o)));
  if (!ok.length) return null;
  // the dearer tiers knock less often
  const weights = ok.map((c) => 1 / (1 + (RANK_FEE[rankOf(c.id)] - RANK_FEE.D) / 25));
  let x = roll(ely.seed, 'gate', k) * weights.reduce((s, w) => s + w, 0);
  for (let i = 0; i < ok.length; i += 1) { x -= weights[i]; if (x <= 0) return ok[i].id; }
  return ok[ok.length - 1].id;
}

const INC_KIND = {
  power: 'Βραχυκύκλωμα', nuclear: 'Διαρροή', water: 'Πλημμύρα', food: 'Φωτιά στην κουζίνα', fuel: 'Φωτιά',
  machine: 'Η μηχανή πάγωσε', blood: 'Κάποιος δάγκωσε τα αποθέματα', storage: 'Καλικάντζαροι στην αποθήκη',
  dorm: 'Καβγάς στους κοιτώνες', hatch: 'Πάγωσε η σχάρα', library: 'Φωτιά στα ράφια', magic: 'Ξέφυγε ένα ξόρκι', machineshop: 'Κόλλησε ο τόρνος', armory: 'Εκπυρσοκρότηση',
  luxury: 'Σπασμένος πολυέλαιος', lab: 'Έκρηξη στους σωλήνες', surgery: 'Ο ασθενής ξύπνησε', business: 'Έφοδος της εφορίας', shrine: 'Το κερί έπεσε',
};
function startIncident(ely, r, t, why) {
  r.inc = { kind: INC_KIND[r.type] || 'Ζημιά', hp: INC_HP * r.w, max: INC_HP * r.w, at: t, tap: t };
  ely.inc += 1;
  r.incs = (r.incs || 0) + 1;
  bump(ely, why === 'Rush' ? 'rushFail' : 'inc');
  note(ely, t, 'ely_inc', r.type);
  say(ely, t, 'inc', `${r.inc.kind}: ${TYPES[r.type].name}${why ? ` (${why})` : ''}.`);
}

// Bring the house up to `now` (never past the close). The snow it makes waits in the rooms for a tap.
function settle(ely, now, strike) {
  const to = Math.min(now, strike?.close_ms ?? strike?.until_ms ?? now);
  if (!(to > ely.at)) return;
  let t = Math.max(ely.at, to - OFFLINE_CAP_H * HOUR);
  const away = to - ely.at > AWAY_H * HOUR;
  let crews = null;
  let fx = null;
  let crewAt = null;
  while (t < to) {
    const dtH = Math.min(DT_H, (to - t) / HOUR);
    const at = momentAt(strike, t);
    const key = `${at.party}|${ely.rooms.filter((r) => r.glenti > t).map((r) => r.id).join()}`;
    if (!crews || crewAt !== key) { crews = crew(ely, at); fx = fxOf(ely); crewAt = key; track(ely, t, crews); }
    // incidents break out on the hour (seeded by the hour), with the room's chaos as the odds;
    // Compromised: now and then a raid empties a quarter of one store
    const bucket = Math.floor((t - ely.t0) / HOUR);
    const nextBucket = Math.floor((t + dtH * HOUR - ely.t0) / HOUR);
    if (nextBucket > bucket) {
      for (const r of ely.rooms) {
        if (r.inc || !crewOf(ely, r).length) continue;
        if (roll(ely.seed, 'inc', nextBucket, r.id) < riskOf(crews.get(r.id), at, r, fx)) { startIncident(ely, r, t, null); fx = fxOf(ely); }
      }
      if (fx.raid > 0 && roll(ely.seed, 'raid', nextBucket) < fx.raid * Math.max(0.2, 1 + Math.min(0, fx.risk))) {
        const res = RES[Math.floor(roll(ely.seed, 'raidOf', nextBucket) * RES.length)];
        ely.res[res] *= 0.75;
        bump(ely, 'raids');
        note(ely, t, 'ely_raid', res);
        say(ely, t, 'inc', `Έφοδος (Compromised): χάθηκε το ένα τέταρτο από ${RES_NAME[res]}.`);
      }
    }
    // Holy Ground: once an Athens day the faithful end every incident
    if (fx.holy > 0 && ely.holy !== athensDay(t) && ely.rooms.some((r) => r.inc)) {
      for (const r of ely.rooms) if (r.inc) { r.inc = null; count(ely, t, 'fight'); bump(ely, 'holy'); note(ely, t, 'ely_incok', 'holy'); }
      ely.holy = athensDay(t);
      fx = fxOf(ely);
      say(ely, t, 'ok', 'Holy Ground: οι πιστοί σου ήρθαν και τα έσβησαν όλα.');
    }
    // power: every room draws; short power slows every room alike
    const draw = ely.rooms.reduce((s, r) => s + drawOf(r, crews.get(r.id), pop(ely) > 0), 0) * dtH;
    const p = draw > 0 ? pull(ely, 'power', draw) / draw : 1;
    // upkeep: water for all, food for the living, blood for the vampires (food twice over without
    // it); frugal ones and those locked in a Cell take less
    const here = housed(ely);
    const cells = new Set(ely.rooms.filter((r) => TYPES[r.type].cell).map((r) => r.id));
    const need = { water: 0, food: 0, blood: 0 };
    for (const id of here) {
      const c = BY_ID.get(id);
      const e = EAT * (c.frugal || 1) * (cells.has(ely.who[id].r) ? 0.5 : 1) * dtH;
      need.water += e;
      need[isVamp(c) ? 'blood' : 'food'] += e;
    }
    const gotW = pull(ely, 'water', need.water);
    const gotB = pull(ely, 'blood', need.blood);
    const wantF = need.food + (need.blood - gotB) * VAMP_FALLBACK;
    const gotF = pull(ely, 'food', wantF);
    const sat = Math.min(need.water > 0 ? gotW / need.water : 1, wantF > 0 ? gotF / wantF : 1);
    const well = 0.5 + 0.5 * sat;
    // production into each room's stock, up to what it holds; incidents fought; training
    for (const r of ely.rooms) {
      const T = TYPES[r.type];
      const cr = crews.get(r.id);
      if (r.inc) {
        const crewFight = (cr?.each || []).reduce((s, o) => s + (skill(ely, o.id, 'phys') / 3) * (BY_ID.get(o.id).brave || 1), 0);
        r.inc.hp -= (crewFight + fx.guard) * dtH * 60;
        if (r.inc.hp <= 0) {
          say(ely, t, 'ok', `${T.name}: ${r.inc.kind}, τέλος.`);
          r.inc = null;
          count(ely, t, 'fight');
          bump(ely, 'out');
          note(ely, t, 'ely_incok', 'crew');
          for (const o of cr?.each || []) ely.who[o.id].fought = (ely.who[o.id].fought || 0) + 1;
          fx = fxOf(ely);
        }
        continue;
      }
      if (T.trains) {
        for (const o of cr?.each || []) {
          if (o.work <= 0) continue; // a statue or a pig learns nothing
          const w = ely.who[o.id];
          w.tr ||= {};
          const was = skill(ely, o.id, T.trains);
          if (was >= 5) continue;
          w.tr[T.trains] = (w.tr[T.trains] || 0) + TRAIN_RATE * dtH * p * r.lvl * (BY_ID.get(o.id).quick || 1);
          if (skill(ely, o.id, T.trains) > was) { bump(ely, 'trained'); note(ely, t, 'ely_dot', `${o.id}:${T.trains}`, was + 1); }
          if (skill(ely, o.id, T.trains) > was) say(ely, t, 'up', `${BY_ID.get(o.id).name}: ${STAT_NAME[T.trains]} ${'•'.repeat(was + 1)}.`);
        }
        continue;
      }
      if (!T.makes) continue;
      let made = rateOf(r, cr, fx) * dtH * (T.manual ? 1 : p) * well; // the hatch is shovelled by hand: no power needed
      if (made <= 0) continue;
      for (const [res, per] of Object.entries(T.burns || {})) {
        const want = per * (cr?.workers || 0) * dtH * p;
        if (want > 0) made *= pull(ely, res, want) / want;
      }
      const room = capOf(r, cr, fx) - r.stock;
      if (made > room) made = Math.max(0, room);
      r.stock += made;
      r.made = (r.made || 0) + made;
      // who made it: shared by the work each put in, and the hours they worked
      for (const o of cr?.each || []) {
        if (o.work <= 0) continue;
        const w = ely.who[o.id];
        w.h = (w.h || 0) + dtH;
        if (made > 0) { w.made ||= {}; w.made[T.makes] = (w.made[T.makes] || 0) + made * (o.work / cr.work); }
      }
    }
    // a shortage that lasts sends someone away: the least happy of those going without
    const lacking = sat < 0.9; // a real shortage, not a crumb missing
    ely.short = lacking ? ely.short + dtH : Math.max(0, ely.short - 2 * dtH);
    if (away) ely.short = Math.min(ely.short, LEAVE_H / 2);
    if (ely.short >= LEAVE_H && here.length) {
      const happy = new Map();
      for (const cr of crews.values()) for (const o of cr.each) happy.set(o.id, o.happy);
      const leaving = here.filter((id) => !BY_ID.get(id).bound && !goldBy(ely, id) && !cells.has(ely.who[id].r))
        .sort((a, b) => (happy.get(a) ?? 40) - (happy.get(b) ?? 40) || (a < b ? -1 : 1))[0];
      if (leaving) {
        delete ely.who[leaving];
        bump(ely, 'left');
        note(ely, t, 'ely_left', leaving);
        say(ely, t, 'leave', `${BY_ID.get(leaving).name} έφυγε από την πύλη: δεν άντεξε άλλο χωρίς φαγητό και νερό.`);
        crews = null;
      }
      ely.short = LEAVE_H / 2;
    }
    // the gate: a knock every so often (sooner with a Postern), the visitor waits a while.
    // A visitor still inside their wait is never swapped for the next knock (the UI promised "φεύγει σε X").
    if (t >= ely.gate.next) {
      const waiting = ely.gate.id && t < ely.gate.until;
      const id = !waiting && (pop(ely) < beds(ely) || ely.gate.k === 0) ? visitor(ely, ely.gate.k) : null;
      ely.gate.k += 1;
      if (id) { ely.gate.id = id; ely.gate.until = ely.gate.next + GATE_WAIT * 60e3; }
      ely.gate.next += Math.max(GATE_FLOOR, GATE_MIN / (1 + fx.gate)) * 60e3;
    }
    if (ely.gate.id && t >= ely.gate.until) ely.gate.id = null;
    t += dtH * HOUR;
  }
  ely.at = to;
}

// ── Actions (each returns { ok: true, ... } or { error }, and changes `ely` only on ok) ──
const roomOf = (ely, id) => (typeof id === 'string' ? ely.rooms.find((r) => r.id === id) : null);
const NO_ROOM = { error: 'Δεν υπάρχει τέτοιο δωμάτιο.' };

function unlock(ely, type, balance) {
  const T = TYPES[type];
  if (!T) return { error: 'Δεν υπάρχει τέτοιο δωμάτιο.' };
  if (ely.unlocked.includes(type)) return { error: `${T.name}: ήδη ανοιχτό.` };
  if (pop(ely) < T.pop) return { error: `${T.name}: θέλει ${T.pop} ένοικους (έχεις ${pop(ely)}).` };
  if ((T.need || 1) > ely.haven) return { error: `${T.name}: θέλει Haven ${'•'.repeat(T.need)}.` };
  const cost = unlockCost(ely, type);
  if (cost > balance) return { error: 'Δεν φτάνει το χιόνι.' };
  ely.unlocked.push(type);
  ely.spent += cost;
  bump(ely, 'unlocks');
  return { ok: true, cost };
}
function build(ely, type, f, x, balance, now) {
  const T = TYPES[type];
  if (!T) return { error: 'Δεν υπάρχει τέτοιο δωμάτιο.' };
  if (!ely.unlocked.includes(type)) return { error: `${T.name}: δεν το έχεις ξεκλειδώσει.` };
  if (!Number.isInteger(f) || !Number.isInteger(x) || f < 0 || f >= MAX_FLOORS || x < 0 || x >= COLS) return { error: 'Εκεί δεν χτίζεται.' };
  if (f >= HAVEN[ely.haven].floors) return { error: `Το Haven ${'•'.repeat(ely.haven)} έχει ως ${HAVEN[ely.haven].floors} ορόφους: ανέβασέ το.` };
  if (T.once && countOf(ely, type)) return { error: `${T.name}: ένα σε κάθε Haven.` };
  if ((T.need || 1) > ely.haven) return { error: `${T.name}: θέλει Haven ${'•'.repeat(T.need)}.` };
  if (!freeAt(ely, f, x)) return { error: 'Η θέση είναι πιασμένη.' };
  if (!reached(ely, f, x)) return { error: 'Χτίζεται μόνο δίπλα στο ασανσέρ ή σε άλλο δωμάτιο.' };
  if (f > 0 && !ely.rooms.some((r) => r.f === f - 1)) return { error: 'Χτίσε πρώτα τον από πάνω όροφο.' };
  const cost = buildCost(ely, type);
  if (cost > balance) return { error: 'Δεν φτάνει το χιόνι.' };
  const r = addRoom(ely, type, f, x);
  ely.spent += cost;
  bump(ely, 'built');
  count(ely, now, 'build');
  return { ok: true, cost, room: fuse(ely, r, now) };
}
function upgrade(ely, roomId, balance, now) {
  const r = roomOf(ely, roomId);
  if (!r) return NO_ROOM;
  const cost = upgradeCost(ely, r);
  if (cost == null) return { error: 'Είναι ήδη στο τελευταίο επίπεδο.' };
  if (r.type === 'library' && ely.haven < 2) return { error: 'Σε Haven • η Library μένει στη μία τελεία.' };
  if (cost > balance) return { error: 'Δεν φτάνει το χιόνι.' };
  r.lvl += 1;
  ely.spent += cost;
  bump(ely, 'upgrades');
  count(ely, now, 'build');
  return { ok: true, cost, room: fuse(ely, r, now) };
}
// The room merges with a twin (same type and level) right beside it: up to three wide.
function merge(ely, roomId, now, with_ = null) {
  const r = roomOf(ely, roomId);
  if (!r) return NO_ROOM;
  if (!mergeable(r.type)) return { error: 'Τα merits δεν ενώνονται: ανέβασε τις τελείες τους.' };
  const twin = with_ || twinOf(ely, r);
  if (!twin) return { error: 'Χρειάζεται ένα ίδιο δωμάτιο, στο ίδιο επίπεδο, ακριβώς δίπλα.' };
  if (r.inc || twin.inc) return { error: 'Σταμάτα πρώτα το περιστατικό.' };
  r.x = Math.min(r.x, twin.x);
  r.w += twin.w;
  r.stock += twin.stock;
  r.made = (r.made || 0) + (twin.made || 0);
  r.incs = (r.incs || 0) + (twin.incs || 0);
  bump(ely, 'merges');
  for (const id of housed(ely)) if (ely.who[id].r === twin.id) ely.who[id].r = r.id;
  ely.rooms = ely.rooms.filter((o) => o !== twin);
  count(ely, now, 'merge');
  return { ok: true };
}
// Twins that meet (a new room, or one just raised to its neighbour's level) join on their own,
// as many times as fits; the left one carries on. Returns the id of the room that is left.
function fuse(ely, r, now) {
  let cur = r;
  for (let twin = mergeable(cur.type) && twinOf(ely, cur); twin && !twin.inc && !cur.inc; twin = twinOf(ely, cur)) {
    const [keep, drop] = twin.x < cur.x ? [twin, cur] : [cur, twin];
    merge(ely, keep.id, now, drop);
    cur = keep;
  }
  return cur.id;
}
function demolish(ely, roomId) {
  const r = roomOf(ely, roomId);
  if (!r) return NO_ROOM;
  if (crewOf(ely, r).length || housed(ely).some((id) => ely.who[id].r === r.id)) return { error: 'Βγάλε πρώτα όσους δουλεύουν εκεί.' };
  if (r.type === 'dorm' && beds(ely) - bedsOf(r) < pop(ely)) return { error: 'Θα έμεναν ένοικοι χωρίς κρεβάτι.' };
  if (ely.rooms.some((o) => o.f === r.f + 1) && ely.rooms.filter((o) => o.f === r.f).length === 1) return { error: 'Κρατάει τον από κάτω όροφο.' };
  if (ely.rooms.some((o) => o.f === r.f && o.x > r.x)) return { error: 'Θα κοβόταν ο δρόμος για τα δωμάτια πιο μέσα: γκρέμισε πρώτα εκείνα.' };
  ely.rooms = ely.rooms.filter((o) => o !== r);
  bump(ely, 'demolished');
  return { ok: true };
}
// Put a resident to work in a room, or (room = null) send it to rest in the dorms.
function assign(ely, id, roomId) {
  const c = BY_ID.get(id);
  const w = c && ely.who[id];
  if (!w) return { error: 'Δεν μένει εδώ.' };
  const r = roomId == null ? null : roomOf(ely, roomId);
  if (roomId != null && !r) return NO_ROOM;
  if ((r?.id || null) === (w.r || null)) return { error: 'Είναι ήδη εκεί.' };
  if (w.r && c.bound) return { error: `${c.name} δεν κουνιέται. ${c.bound}` };
  const gold = goldBy(ely, id);
  if (gold) return { error: `${c.name} δεν κουνιέται: ${gold.name} το έκανε χρυσό.` };
  if (r) {
    if (r.type === 'dorm') return assign(ely, id, null);
    if (!allowed(c, r.type)) return { error: `${c.name} δεν μπαίνει εκεί: ${TYPES[r.type].name}.` };
    if (!seatsOf(r)) return { error: `${TYPES[r.type].name}: δουλεύει μόνο του, δεν θέλει κανέναν.` };
    if (housed(ely).filter((x) => ely.who[x].r === r.id).length >= seatsOf(r)) return { error: `${TYPES[r.type].name}: δεν χωράει άλλος.` };
  }
  w.r = r ? r.id : null;
  bump(ely, 'moves');
  return { ok: true };
}
// The free seat where this resident does most good (the liked room breaks ties). None: the dorms.
function placeBest(ely, id) {
  const c = BY_ID.get(id);
  const seats = ely.rooms.filter((r) => TYPES[r.type].makes && !r.inc && allowed(c, r.type)
    && housed(ely).filter((x) => ely.who[x].r === r.id).length < seatsOf(r));
  // an empty producer first (a supply nobody makes starves the house), then the dots
  const score = (r) => skill(ely, id, TYPES[r.type].stat) * (likedType(c) === r.type ? LIKE_MULT : 1) * (TYPES[r.type].makes === 'snow' ? 1.2 : 1)
    * (crewOf(ely, r).length ? 1 : 3);
  const best = seats.sort((a, b) => score(b) - score(a))[0];
  if (best) ely.who[id].r = best.id;
}
function admit(ely, id, balance, union, now, viaGate = false) {
  const c = BY_ID.get(id);
  if (!c) return { error: 'Δεν υπάρχει τέτοιο πλάσμα.' };
  if (ely.who[id]) return { error: `${c.name}: ήδη μέσα.` };
  if (viaGate && (ely.gate.id !== id || now >= ely.gate.until)) return { error: 'Δεν περιμένει πια στην πύλη.' };
  if (pop(ely) + (c.beds || 1) > beds(ely)) return { error: c.beds > 1 ? `${c.name} θέλει ${c.beds} κρεβάτια: χτίσε ή αναβάθμισε έναν κοιτώνα.` : 'Δεν έχει κρεβάτι: χτίσε ή αναβάθμισε έναν κοιτώνα.' };
  for (const other of housed(ely)) {
    const r = rulesOf(HARD, c, BY_ID.get(other));
    if (r) return { error: `${c.name} δεν μπαίνει: ${BY_ID.get(other).name} μένει ήδη εδώ. ${r.why}`, blocker: other };
  }
  const fee = feeOf(ely, id, union, viaGate);
  if (fee > balance) return { error: 'Δεν φτάνει το χιόνι για την είσοδο.' };
  ely.who[id] = { r: null, at: now };
  if (!(ely.met ||= []).includes(id)) ely.met.push(id);
  placeBest(ely, id);
  if (viaGate) ely.gate.id = null;
  ely.spent += fee;
  count(ely, now, 'admit');
  bump(ely, 'hired');
  bump(ely, 'fees', fee);
  ely.st.peak = Math.max(ely.st.peak || 0, pop(ely));
  return { ok: true, fee };
}
function dismiss(ely) {
  if (!ely.gate.id) return { error: 'Δεν περιμένει κανείς.' };
  note(ely, ely.at, 'ely_no', ely.gate.id);
  ely.gate.id = null;
  return { ok: true };
}
function evict(ely, id) {
  const c = BY_ID.get(id);
  const w = c && ely.who[id];
  if (!w) return { error: 'Δεν μένει εδώ.' };
  if (c.bound) return { error: `${c.name} δεν φεύγει. ${c.bound}` };
  const gold = goldBy(ely, id);
  if (gold) return { error: `${c.name} δεν φεύγει: ${gold.name} το έκανε χρυσό.` };
  delete ely.who[id];
  bump(ely, 'evicted');
  return { ok: true };
}
// Tap a room: its stock goes to the stores (snow: back to the caller, for the balance).
function collect(ely, roomId, now) {
  const r = roomOf(ely, roomId);
  if (!r) return NO_ROOM;
  const what = TYPES[r.type].makes;
  if (!what || r.stock < 0.01) return { error: 'Δεν έχει τίποτα ακόμα.' };
  let snow = 0;
  if (what === 'snow') {
    snow = (r.stock * ely.S) / 1000 * (1 - Math.min(0.5, fxOf(ely).rent)); // Shared: the landlord's cut
    r.stock = 0;
    ely.earned += snow;
    count(ely, now, 'snow');
    bump(ely, 'snow', snow);
  } else {
    const room = Math.max(0, storeCap(ely) - ely.res[what]);
    if (room <= 0.01) return { error: `Η αποθήκη για ${RES_NAME[what]} είναι γεμάτη.` };
    const take = Math.min(room, r.stock);
    ely.res[what] += take;
    r.stock -= take;
    bump(ely, `got_${what}`, take);
  }
  count(ely, now, 'collect');
  bump(ely, 'collects');
  return { ok: true, snow };
}
// A γλέντι: snow buys a room two hours of good mood (more work, less trouble).
const glentiCost = (ely, r) => Math.ceil(ely.S * (GLENTI_FEE / 1000) * r.w);
function glenti(ely, roomId, balance, now) {
  const r = roomOf(ely, roomId);
  if (!r) return NO_ROOM;
  if (r.type === 'dorm' || TYPES[r.type].cell || !crewOf(ely, r).length) return { error: 'Γλέντι γίνεται σε δωμάτιο με κόσμο που δουλεύει.' };
  if (r.inc) return { error: 'Σταμάτα πρώτα το περιστατικό.' };
  if (r.glenti > now) return { error: 'Το γλέντι κρατάει ακόμα.' };
  const cost = glentiCost(ely, r);
  if (cost > balance) return { error: 'Δεν φτάνει το χιόνι.' };
  r.glenti = now + GLENTI_H * HOUR;
  ely.spent += cost;
  bump(ely, 'glenti');
  return { ok: true, cost };
}
// Rush: the room fills up at once, unless the roll says an incident (likelier with each recent rush).
function rush(ely, roomId, now, at = {}) {
  const r = roomOf(ely, roomId);
  if (!r) return NO_ROOM;
  if (!TYPES[r.type].makes) return { error: 'Αυτό το δωμάτιο δεν βγάζει κάτι.' };
  if (r.inc) return { error: 'Σταμάτα πρώτα το περιστατικό.' };
  const cr = crew(ely, at).get(r.id);
  if (!cr || cr.work <= 0) return { error: 'Δεν δουλεύει κανείς εκεί.' };
  const fx = fxOf(ely);
  r.rush = (r.rush || []).filter((t) => now - t < RUSH_WINDOW);
  const risk = rushRisk(r, cr, at, fx, now);
  r.rush.push(now);
  // Only the count matters and the risk caps at 0.9 long before RUSH_KEEP: spam (878 in a window, 12-19)
  // once grew stats past its 64 KB TEXT column and failed every save.
  if (r.rush.length > RUSH_KEEP) r.rush = r.rush.slice(-RUSH_KEEP);
  ely.n += 1;
  count(ely, now, 'rush');
  bump(ely, 'rush');
  if (roll(ely.seed, 'rush', ely.n) < risk) {
    startIncident(ely, r, now, 'Rush');
    return { ok: true, incident: true, risk };
  }
  r.stock = capOf(r, cr, fx);
  return { ok: true, incident: false, risk };
}
// Taps on an incident: at most TAPS_PER_S a second since the last ones count.
function fight(ely, roomId, taps, now) {
  const r = roomOf(ely, roomId);
  if (!r) return NO_ROOM;
  if (!r.inc) return { error: 'Δεν συμβαίνει κάτι εκεί.' };
  const n = Math.max(0, Math.min(Math.floor(Number(taps) || 0), Math.ceil(((now - (r.inc.tap || r.inc.at)) / 1000) * TAPS_PER_S), 60));
  r.inc.tap = now;
  bump(ely, 'taps', n);
  r.inc.hp -= n * TAP_HP * (1 + fxOf(ely).tap); // Hidden Armory
  if (r.inc.hp <= 0) {
    say(ely, now, 'ok', `${TYPES[r.type].name}: ${r.inc.kind}, τέλος.`);
    r.inc = null;
    count(ely, now, 'fight');
    bump(ely, 'out');
    note(ely, now, 'ely_incok', 'taps');
    return { ok: true, done: true };
  }
  return { ok: true, done: false };
}
// Raise the Haven rating: more floors; Cell, Laboratory, Business at ••, Furcus at •••.
function raiseHaven(ely, balance) {
  const next = HAVEN[ely.haven + 1];
  if (!next) return { error: 'Το Haven είναι ήδη •••.' };
  if (pop(ely) < next.pop) return { error: `Haven ${'•'.repeat(ely.haven + 1)}: θέλει ${next.pop} ένοικους (έχεις ${pop(ely)}).` };
  const cost = havenCost(ely);
  if (cost > balance) return { error: 'Δεν φτάνει το χιόνι.' };
  ely.haven += 1;
  ely.spent += cost;
  // the house grows: S scales, and the snow already waiting in the rooms keeps its worth
  for (const r of ely.rooms) if (TYPES[r.type].makes === 'snow') r.stock /= next.scale;
  ely.S *= next.scale;
  bump(ely, 'haven');
  return { ok: true, cost };
}
// Take a Haven Flaw dot (snow now) or buy one off (BUYOFF times that).
function flaw(ely, k, take, balance) {
  const F = FLAWS[k];
  if (!F) return { error: 'Δεν υπάρχει τέτοιο flaw.' };
  ely.flaws ||= {};
  const n = ely.flaws[k] || 0;
  if (take) {
    if (n >= F.max) return { error: `${F.name}: ως ${'•'.repeat(F.max)}.` };
    ely.flaws[k] = n + 1;
    const snow = flawPay(ely, k);
    ely.earned += snow;
    bump(ely, 'flaws');
    bump(ely, 'flawSnow', snow);
    return { ok: true, snow };
  }
  if (!n) return { error: `Δεν έχεις ${F.name}.` };
  const cost = Math.ceil(flawPay(ely, k) * BUYOFF);
  if (cost > balance) return { error: 'Δεν φτάνει το χιόνι.' };
  if (n === 1) delete ely.flaws[k]; else ely.flaws[k] = n - 1;
  ely.spent += cost;
  bump(ely, 'buyoffs');
  return { ok: true, cost };
}
function claim(ely, i, now) {
  const g = daily(ely, now).goals[i];
  if (!g) return { error: 'Δεν υπάρχει τέτοιος στόχος.' };
  if (g.paid) return { error: 'Τον πληρώθηκες ήδη.' };
  if (g.got < GOALS[g.k].n) return { error: 'Δεν τον έχεις φτάσει ακόμα.' };
  g.paid = true;
  const snow = Math.ceil((ely.S * DAILY_REWARD) / 1000);
  ely.earned += snow;
  bump(ely, 'goals');
  bump(ely, 'goalSnow', snow);
  return { ok: true, snow };
}

// The kiosk on the street: once an Athens day, a little something for the house.
function kiosk(ely, now) {
  const day = athensDay(now);
  if (ely.kiosk === day) return { error: 'Το περίπτερο σε κέρασε ήδη σήμερα. Ξαναπέρνα αύριο.' };
  ely.kiosk = day;
  const snow = Math.ceil((ely.S * (KIOSK[0] + roll(ely.seed, 'kiosk', day) * (KIOSK[1] - KIOSK[0]))) / 1000);
  ely.earned += snow;
  bump(ely, 'kiosk');
  bump(ely, 'kioskSnow', snow);
  return { ok: true, snow };
}

// ── Words ──
const TAG_ONE = { vampire: 'ένας μεγαλύτερος βρικόλακας', undead: 'κάποιος νεκρός', underworld: 'κάποιος του Κάτω Κόσμου', beast: 'ένα θηρίο' };
const TAG_ALL = { vampire: 'βρικόλακας', beast: 'θηρίο', goblin: 'καλικάντζαρος', undead: 'νεκρός' };
const nameOf = (id) => BY_ID.get(id)?.name || id;
const who = (x) => (x[0] === '#' ? TAG_ONE[x.slice(1)] || x.slice(1) : nameOf(x));
const pct = (v) => `${v > 0 ? '+' : ''}${Math.round(v * 100)}%`;
const typeNames = (c) => TYPE_IDS.filter((t) => t !== 'dorm' && allowed(c, t)).map((t) => TYPES[t].name);
// [trait, icon, text]. For a new icon run `npm run icons -- name` in front/, or players see its name.
const SAY = [
  ['bound', 'lock', (c) => c.bound],
  ['only', 'home', (c) => `Δουλεύει μόνο: ${typeNames(c).join(', ')}.`],
  ['beds', 'bed', (c) => `Πιάνει ${c.beds} κρεβάτια.`],
  ['alone', 'person', (c) => c.alone],
  ['immune', 'shield', (c) => `Δεν παθαίνει τίποτα από: ${c.immune.map(nameOf).join(', ')}.`],
  ['pigs', 'savings', (c) => c.pigs],
  ['eats', 'dangerous', (c) => c.eats],
  ['needs', 'group', (c) => `Δουλεύει μόνο όταν στο ίδιο δωμάτιο είναι ${who(c.needs)}.`],
  ['near', 'swap_vert', (c) => `Δουλεύει μόνο όταν ${who(c.near)} δουλεύει σε δωμάτιο δίπλα.`],
  ['night', 'dark_mode', () => 'Δεν ανήκει στο σωματείο: δουλεύει μόνο στο πάρτι της απεργίας, και τότε στο 100%.'],
  ['mimic', 'content_copy', () => 'Κάνει ό,τι κάνει ο καλύτερος εργάτης του δωματίου, με τον ίδιο ρυθμό.'],
  ['golden', 'paid', (c) => `${c.golden} Οι συγκάτοικοι δουλεύουν ×${GOLD}, αλλά δεν αλλάζουν δωμάτιο ούτε φεύγουν όσο δουλεύουν μαζί.`],
  ['pair', 'local_florist', (c) => c.pair.why],
  ['kin', 'diversity_3', (c) => `Κάθε ${TAG_ALL[c.kin.tag.slice(1)] || c.kin.tag} στο σπίτι δουλεύει ${pct(c.kin.v)} (ως ${pct(KIN_MAX)}).`],
  ['wingWork', 'trending_up', (c) => `Οι άλλοι στο δωμάτιο: ${pct(c.wingWork)} δουλειά.`],
  ['humble', 'balance', (c) => `${c.humble} Ο πιο παραγωγικός του δωματίου χάνει τη μισή δουλειά.`],
  ['leech', 'trending_down', (c) => `Παίρνει ${Math.round(c.leech.v * 100)}% από τη δουλειά κάθε συγκάτοικου${c.leech.of ? ` (μόνο αν είναι ${TAG_ALL[c.leech.of.slice(1)]})` : ''} και το κάνει ×${LEECH_GAIN} δική του.`],
  ['stir', 'local_fire_department', (c) => `Κάθε καβγάς στο δωμάτιο μετράει ×${1 + c.stir} για τα περιστατικά.`],
  ['fated', 'all_inclusive', () => 'Στο δωμάτιο δεν υπάρχουν καβγάδες ούτε φιλίες: όλα είναι ήδη γραμμένα.'],
  ['partyChaos', 'celebration', (c) => `Στο πάρτι της απεργίας φέρνει ×${c.partyChaos} περιστατικά.`],
  ['hush', 'volume_off', (c) => `Όποιος είναι ${TAG_ALL[c.hush.slice(1)] || c.hush} στο δωμάτιο δεν προκαλεί περιστατικά.`],
  ['wingChaos', 'healing', (c) => `Περιστατικά στο δωμάτιο: ${pct(c.wingChaos)}.`],
  ['thrift', 'sell', (c) => `Η αναβάθμιση του δωματίου κοστίζει το ${Math.round(c.thrift * 100)}%.`],
  ['brave', 'sports_martial_arts', (c) => `Στα περιστατικά παλεύει ×${c.brave}.`],
  ['frugal', 'eco', (c) => `Τρώει και πίνει το ${Math.round(c.frugal * 100)}%.`],
  ['quick', 'school', (c) => `Μαθαίνει ×${c.quick} πιο γρήγορα (Library, Machine Shop, Luxury).`],
];
const sayOf = (c) => SAY.filter(([k]) => c[k] != null && c[k] !== false).map(([, icon, f]) => ({ icon, text: f(c) }));
const STILL_SAY = {
  stone: (s) => `${nameOf(s.id)}: άγαλμα. ${nameOf(s.by)} δεν θέλει κανέναν στο δωμάτιο.`,
  pig: (s) => `${nameOf(s.id)}: γουρούνι, από τη στιγμή που ήρθε ${nameOf(s.by)}. Δεν δουλεύει.`,
  eaten: (s) => `${nameOf(s.id)}: ${nameOf(s.by)} το κατάπιε. Θα βγει όταν αλλάξει δωμάτιο ένας από τους δύο.`,
  needs: (s) => `${nameOf(s.id)}: κάθεται. Δουλεύει μόνο όταν στο δωμάτιο είναι ${who(s.by)}.`,
  near: (s) => `${nameOf(s.id)}: περιμένει. Δουλεύει μόνο όταν ${who(s.by)} δουλεύει σε δωμάτιο δίπλα.`,
  night: (s) => `${nameOf(s.id)}: κοιμάται ως το πάρτι της απεργίας.`,
};

// What the front draws: the house now, with real snow figures and every price worked out.
function describe(ely, union, now, at = {}) {
  const crews = crew(ely, { t: now, ...at });
  const fx = fxOf(ely);
  const cap = storeCap(ely);
  const snow = (permille) => (permille * ely.S) / 1000;
  const rooms = ely.rooms.map((r) => {
    const cr = crews.get(r.id);
    const T = TYPES[r.type];
    const isSnow = T.makes === 'snow';
    return {
      id: r.id, type: r.type, f: r.f, x: r.x, w: r.w, lvl: r.lvl, max: maxLvl(r.type), seats: seatsOf(r), beds: bedsOf(r),
      ids: housed(ely).filter((id) => ely.who[id].r === r.id),
      makes: T.makes || null,
      stock: isSnow ? snow(r.stock) : r.stock, cap: isSnow ? snow(capOf(r, cr, fx)) : capOf(r, cr, fx),
      rate: isSnow ? snow(rateOf(r, cr, fx)) : rateOf(r, cr, fx), draw: drawOf(r, cr, pop(ely) > 0),
      inc: r.inc ? { kind: r.inc.kind, hp: Math.max(0, r.inc.hp), max: r.inc.max } : null,
      risk: riskOf(cr, at, r, fx), rush: rushRisk(r, cr, at, fx, now),
      upgrade: r.type === 'library' && ely.haven < 2 ? null : upgradeCost(ely, r),
      merge: mergeable(r.type) && !!twinOf(ely, r),
      beefs: cr?.beefs || [], friends: cr?.friends || [],
      still: (cr?.still || []).map((s) => ({ ...s, text: STILL_SAY[s.why](s) })),
      work: Object.fromEntries((cr?.each || []).map((o) => [o.id, Math.round(o.work * 100) / 100])),
      made: isSnow ? snow(r.made || 0) : r.made || 0, incs: r.incs || 0,
      glenti: r.glenti > now ? r.glenti : null, glenti_cost: glentiCost(ely, r),
    };
  });
  const happy = {};
  for (const cr of crews.values()) for (const o of cr.each) happy[o.id] = Math.round(o.happy);
  const flow = Object.fromEntries(RES.map((k) => [k, 0]));
  for (const r of rooms) if (r.makes && r.makes !== 'snow' && !r.inc) flow[r.makes] += r.rate;
  for (const r of ely.rooms) {
    flow.power -= drawOf(r, crews.get(r.id), pop(ely) > 0);
    for (const [res, per] of Object.entries(TYPES[r.type].burns || {})) flow[res] -= per * (crews.get(r.id)?.workers || 0);
  }
  const cells = new Set(ely.rooms.filter((r) => TYPES[r.type].cell).map((r) => r.id));
  for (const id of housed(ely)) {
    const c = BY_ID.get(id);
    const e = EAT * (c.frugal || 1) * (cells.has(ely.who[id].r) ? 0.5 : 1);
    flow.water -= e;
    flow[isVamp(c) ? 'blood' : 'food'] -= e;
  }
  const d = daily(ely, now);
  const next = HAVEN[ely.haven + 1];
  return {
    v: 2, S: ely.S, spent: ely.spent, earned: ely.earned, pop: pop(ely), beds: beds(ely), cols: COLS,
    haven: { lvl: ely.haven, floors: HAVEN[ely.haven].floors, next: next ? { pop: next.pop, cost: havenCost(ely), floors: next.floors, scale: next.scale } : null },
    sets: setsOf(ely).map((x) => ({ id: x.id, have: x.have, on: x.on })),
    met: [...new Set([...(ely.met || []), ...Object.keys(ely.who)])],
    flaws: Object.fromEntries(Object.keys(FLAWS).map((k) => [k, { n: ely.flaws?.[k] || 0, pay: flawPay(ely, k), buyoff: Math.ceil(flawPay(ely, k) * BUYOFF) }])),
    fx: Object.fromEntries(Object.entries(fx).filter(([, v]) => v)),
    rooms, unlocked: ely.unlocked,
    res: Object.fromEntries(RES.map((k) => [k, Math.floor(ely.res[k] * 10) / 10])), cap, flow,
    short: ely.short, leave_h: LEAVE_H,
    who: Object.fromEntries(housed(ely).map((id) => {
      const w = ely.who[id];
      return [id, {
        r: w.r, dots: dotsOf(ely, id), happy: happy[id] ?? Math.max(0, Math.min(100, 50 + fx.happy)), since: w.at,
        h: w.h || 0, fought: w.fought || 0, made: Object.fromEntries(Object.entries(w.made || {}).map(([k, v]) => [k, k === 'snow' ? snow(v) : v])),
      }];
    })),
    st: { ...(ely.st || {}), incNow: ely.rooms.filter((r) => r.inc).length },
    gate: ely.gate.id && now < ely.gate.until
      ? { id: ely.gate.id, until: ely.gate.until, fee: feeOf(ely, ely.gate.id, union, true), next: ely.gate.next }
      : { id: null, next: ely.gate.next },
    fees: Object.fromEntries(CREATURES.filter((c) => !ely.who[c.id]).map((c) => [c.id, feeOf(ely, c.id, union)])),
    prices: Object.fromEntries(TYPE_IDS.map((t) => [t, { unlock: unlockCost(ely, t), build: buildCost(ely, t) }])),
    kiosk: ely.kiosk !== athensDay(now),
    daily: d.goals.map((g) => ({ ...g, n: GOALS[g.k].n, text: GOALS[g.k].text, reward: Math.ceil((ely.S * DAILY_REWARD) / 1000) })),
    news: ely.news,
  };
}

const catalog = () => ({
  types: Object.fromEntries(TYPE_IDS.map((t) => [t, { ...TYPES[t], max: maxLvl(t), seats: TYPES[t].seats === 0 || t === 'dorm' ? 0 : SEATS }])),
  stats: STAT_NAME, res: RES_NAME, haven: HAVEN, flaws: FLAWS, buyoff: BUYOFF, ranks: RANKS, rank_fee: RANK_FEE,
  found_share: FOUND_SHARE, min_s: MIN_S,
  creatures: CREATURES.map((c) => ({
    ...c, tags: c.tags || [], say: sayOf(c), dots: DOTS.get(c.id), rank: rankOf(c.id), vamp: isVamp(c),
    rooms: TYPE_IDS.filter((t) => t !== 'dorm' && seatsOf({ type: t, w: 1, lvl: 1 }) && allowed(c, t)), likes: likedType(c),
  })),
  hard: HARD, soft: SOFT, friend: FRIEND,
  rules: { seats: SEATS, gate_off: GATE_OFF, union: UNION_DISCOUNT, leave_h: LEAVE_H, party: PARTY_CHAOS, glenti_h: GLENTI_H, glenti_happy: GLENTI_HAPPY },
  sets: SETS.map(({ id, name, of, need, fx }) => ({ id, name, of, need, fx })),
});

module.exports = {
  WINGS, CREATURES, BY_ID, HARD, SOFT, FRIEND, FOUND_SHARE, foundS, MIN_S, START, STOCK_SNOW_H, TYPES, STATS, RES, GOALS, OFFLINE_CAP_H, PARTY_CHAOS, UNION_DISCOUNT, LEAVE_H, AWAY_H, SEATS, COLS,
  HAVEN, FLAWS, BUYOFF, RANKS, RANK, RANK_FEE, DOTS,
  matches, rulesOf, roll, emptyHouse, founded, housed, pop, beds, storeCap, feeOf, buildCost, unlockCost, upgradeCost, skill, allowed, fxOf,
  crew, rateOf, capOf, riskOf, momentAt, PRICE_K, STRIKE_FLOOR, strikePay, settle, isOpen, daily,
  unlock, build, upgrade, merge, demolish, assign, admit, dismiss, evict, collect, rush, glenti, fight, claim, kiosk, raiseHaven, flaw, SETS, setsOf,
  describe, catalog, sayOf,
};
