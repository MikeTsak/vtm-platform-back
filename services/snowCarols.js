// services/snowCarols.js
//
// Κάλαντα: the snow game's rhythm game (routes/snow.js /api/snow/carols,
// front/src/components/SnowCarols.jsx), open only on the Athens dates in
// app_settings snow_carol_days (Admin > Snow / the admin Calendar).
//
// Redesigned 12-22 (user: "Παρέα, play anytime"): every active player character
// and public NPC is a door. You knock alone or open a παρέα of up to four
// carollers, each playing one part of the same song whenever they like:
// the melody, the τρίγωνο, the bass, the second voice. Tiles fall down 4
// lanes Piano-Tiles style: taps, holds (keep the lane pressed), doubles (two
// lanes at once) and τρίγωνο rolls (tap fast until the tile passes). The
// parts are stitched into one performance (the hit tiles of every part, laid
// on the song's beats) that the host listens to and answers: the door opens
// with a treat, asks for more ("Ξανά!"), or stays shut. NPC doors, and hosts
// who don't answer in time, answer by themselves (autoAnswer).
//
// The server builds every chart (deterministic from song, part, speed, seed)
// and re-builds it to judge: a tile can only count as hit if it had reached
// the line by the server's clock. A perfect bot is capped, not banned.
// Pure functions: tests in tests/snowCarols.test.js.

// ── Songs ──
// "pitch/beats", a beat = a quarter note. Public-domain melodies only.
// The Greek κάλαντα are transcribed note for note from the scores on
// mesaaptotragoudi.gr (Πανελλήνια, Κέρκυρας, Θράκης/Ορεστιάδας, read 12-22);
// one pass of the tune is one stanza, so `notes` is a pass and `passes`
// says how many stanzas are sung. `lines` = the note (within a pass) where
// each line of a stanza starts; `stanzas` = the words, shown while playing.
// key = [tonic midi, 'major'|'minor'] (the second voice and the bass are
// built in it); bar = beats per bar; pickup = beats before the first
// downbeat; pulses = where the beats fall in a bar (7/8 is 3+2+2).
// The English carols were written from memory (12-16): the user reports wrong notes.
const SONGS = [
  {
    id: 'kalin', title: 'Καλήν εσπέραν άρχοντες', greek: true, bpm: 112, key: [60, 'major'], bar: 4, pickup: 1.5, passes: 3,
    notes: `G4/.5 A4/.5 B4/.5
      C5/1 B4/.5 A4/.5 G4/1 F4/1  E4/2 A4/.5 G4/.5 F4/.5 E4/.5  D4/1.5 D4/.5 E4/.5 F4/.5 G4/.5 A4/.5  G4/1 A4/1 G4/.5 G4/.5 A4/.5 B4/.5
      C5/1 B4/.5 A4/.5 G4/1 F4/1  E4/2 A4/.5 G4/.5 F4/.5 E4/.5  D4/1.5 D4/.5 E4/.5 F4/.5 G4/.5 A4/.5  G4/1 A4/1 G4/.5`,
    lines: [0, 8, 21, 31],
    stanzas: [
      ['Καλήν εσπέραν άρχοντες', 'κι αν είναι ορισμός σας', 'Χριστού τη θεία γέννηση', 'να πω στ’ αρχοντικό σας'],
      ['Χριστός γεννάται σήμερον', 'εν Βηθλεέμ τη πόλη', 'οι ουρανοί αγάλλονται', 'χαίρει η φύσις όλη'],
      ['Εν τω σπηλαίω τίκτεται', 'εν φάτνη των αλόγων', 'ο Βασιλεύς των ουρανών', 'και Ποιητής των όλων'],
    ],
  },
  {
    id: 'kerkyra', title: 'Κάλαντα Κέρκυρας', greek: true, bpm: 126, key: [60, 'major'], bar: 3, pickup: 1.5, passes: 4,
    notes: `E4/.5 E4/.5 F4/.5
      G4/1.5 E4/.5 F4/.5 G4/.5  A4/1.5 A4/.5 G4/.5 A4/.5  B4/1.5 B4/.5 A4/1  G4/1.5 E4/.5 E4/.5 F4/.5
      G4/1.5 E4/.5 F4/.5 G4/.5  A4/1.5 G4/.5 B4/.5 A4/.5  G4/1.5 G4/.5 F4/1  E4/1.5`,
    lines: [0, 15],
    stanzas: [
      ['Καλήν εσπέραν άρχοντες, κι αν είναι ορισμός σας', 'Χριστού τη θεία γέννηση να μπω στ’ αρχοντικό σας'],
      ['Χριστός γεννάται σήμερον εν Βηθλεέμ τη πόλη', 'οι ουρανοί αγάλλονται, χαίρει η φύσις όλη'],
      ['Εν τω σπηλαίω τίκτεται, εν φάτνη των αλόγων', 'ο βασιλεύς των ουρανών και ποιητής των όλων'],
      ['Χρόνια πολλά ευχόμαστε στην οικογένειά σας', 'και του Χριστού η γέννηση να ’ναι βοήθειά σας'],
    ],
  },
  {
    id: 'thraki', title: 'Κάλαντα Θράκης (Ορεστιάδα)', greek: true, bpm: 120, key: [64, 'minor'], bar: 3.5, pickup: 0.5, pulses: [0, 1.5, 2.5], passes: 4,
    notes: `D4/.5
      E4/1.5 B4/1 B4/.5 A4/.5  A4/1 G4/.5 A4/1 B4/.5 C5/.5  B4/1 A4/.5 G4/1 G4/.5 F#4/.5  E4/1 D4/.5 A4/1 A4/.5 F#4/.5
      G4/1 F#4/.5 E4/1 E4/.5 D4/.5  F#4/1 G4/.5 A4/1 B4/.5 A4/.5  G4/1 F#4/.5 E4/1 E4/.5 D4/.5  E4/1 A4/.5 E4/1.5`,
    lines: [0, 18],
    stanzas: [
      ['Χριστός γεννάται, χαρά στον κόσμο', 'χαρά στον κόσμο, στα παλικάρια'],
      ['Σαράντα μέρες, σαράντα νύχτες', 'κι η Παναγιά μας κοιλοπονούσε'],
      ['Κοιλοπονούσε, παρακαλούσε', 'όλους τους άγιους τους Αποστόλους'],
      ['Σ’ αυτό το σπίτι του νοικοκύρη', 'στη φαμελιά του και στα παιδιά του'],
    ],
  },
  {
    id: 'jingle', title: 'Τρίγωνα κάλαντα (Jingle Bells)', bpm: 132, key: [60, 'major'], bar: 4,
    notes: `E4/1 E4/1 E4/2 E4/1 E4/1 E4/2 E4/1 G4/1 C4/1.5 D4/.5 E4/4
      F4/1 F4/1 F4/1.5 F4/.5 F4/1 E4/1 E4/1 E4/.5 E4/.5 E4/1 D4/1 D4/1 E4/1 D4/2 G4/2
      E4/1 E4/1 E4/2 E4/1 E4/1 E4/2 E4/1 G4/1 C4/1.5 D4/.5 E4/4
      F4/1 F4/1 F4/1.5 F4/.5 F4/1 E4/1 E4/1 E4/.5 E4/.5 G4/1 G4/1 F4/1 D4/1 C4/4`,
  },
  {
    id: 'silent', title: 'Άγια Νύχτα (Silent Night)', bpm: 76, key: [60, 'major'], bar: 3,
    notes: `G4/.75 A4/.25 G4/.5 E4/1.5 G4/.75 A4/.25 G4/.5 E4/1.5
      D5/1 D5/.5 B4/1.5 C5/1 C5/.5 G4/1.5
      A4/1 A4/.5 C5/.75 B4/.25 A4/.5 G4/.75 A4/.25 G4/.5 E4/1.5
      A4/1 A4/.5 C5/.75 B4/.25 A4/.5 G4/.75 A4/.25 G4/.5 E4/1.5
      D5/1 D5/.5 F5/.75 D5/.25 B4/.5 C5/1.5 E5/1.5
      C5/.75 G4/.25 E4/.5 G4/.75 F4/.25 D4/.5 C4/3`,
  },
  {
    id: 'wish', title: 'We Wish You a Merry Christmas', bpm: 126, key: [67, 'major'], bar: 3, pickup: 1,
    notes: `D4/1 G4/1 G4/.5 A4/.5 G4/.5 F#4/.5 E4/1 E4/1 E4/1
      A4/1 A4/.5 B4/.5 A4/.5 G4/.5 F#4/1 D4/1 D4/1
      B4/1 B4/.5 C5/.5 B4/.5 A4/.5 G4/1 E4/1 D4/.5 D4/.5 E4/1 A4/1 F#4/1 G4/2
      D4/1 G4/1 G4/1 G4/1 F#4/2 F#4/1 G4/1 F#4/1 E4/1 D4/2
      A4/1 B4/1 A4/1 G4/1 D5/1 D4/1 D4/.5 D4/.5 E4/1 A4/1 F#4/1 G4/3`,
  },
  {
    id: 'deck', title: 'Deck the Halls', bpm: 120, key: [60, 'major'], bar: 4,
    notes: `G4/1.5 F4/.5 E4/1 D4/1 C4/1 D4/1 E4/1 C4/1 D4/.5 E4/.5 F4/.5 D4/.5 E4/1.5 D4/.5 C4/1 B3/1 C4/2
      G4/1.5 F4/.5 E4/1 D4/1 C4/1 D4/1 E4/1 C4/1 D4/.5 E4/.5 F4/.5 D4/.5 E4/1.5 D4/.5 C4/1 B3/1 C4/2
      D4/1.5 E4/.5 F4/1 D4/1 E4/1.5 F4/.5 G4/1 D4/1 E4/.5 F#4/.5 G4/1 A4/.5 B4/.5 C5/1 B4/1 A4/1 G4/2
      G4/1.5 F4/.5 E4/1 D4/1 C4/1 D4/1 E4/1 C4/1 A4/.5 A4/.5 A4/.5 A4/.5 G4/1.5 F4/.5 E4/1 D4/1 C4/2`,
  },
  {
    id: 'joy', title: 'Joy to the World', bpm: 108, key: [60, 'major'], bar: 4,
    notes: `C5/2 B4/1.5 A4/.5 G4/3 F4/1 E4/2 D4/2 C4/3
      G4/1 A4/3 A4/1 B4/3 B4/1 C5/3
      C5/1 C5/1 B4/1 A4/1 G4/1 G4/1.5 F4/.5 E4/1
      C5/1 C5/1 B4/1 A4/1 G4/1 G4/1.5 F4/.5 E4/1
      E4/1 E4/1 E4/1 E4/1 E4/.5 F4/.5 G4/3 F4/.5 E4/.5 D4/1 D4/1 D4/1 D4/.5 E4/.5 F4/3
      E4/.5 D4/.5 C4/1 C5/2 A4/1 G4/1.5 F4/.5 E4/1 F4/1 E4/2 D4/2 C4/4`,
  },
  {
    id: 'faithful', title: 'O Come, All Ye Faithful', bpm: 112, key: [67, 'major'], bar: 4, pickup: 1,
    notes: `G4/1 G4/2 D4/1 G4/1 A4/2 D4/2 B4/1 A4/1 B4/1 C5/1 B4/2 A4/1 G4/1
      G4/2 F#4/1 E4/1 F#4/1 G4/1 A4/1 B4/1 F#4/2 E4/1.5 D4/.5 D4/3
      G4/1 G4/1 F#4/1 G4/1 A4/1 G4/2 D4/1 B4/1 B4/1 A4/1 B4/1 C5/1 B4/2
      A4/1 B4/1 C5/1 B4/1 A4/1 G4/1 F#4/2 G4/1 C5/1 B4/2 A4/1.5 G4/.5 G4/4`,
  },
  {
    id: 'hark', title: 'Hark! The Herald Angels Sing', bpm: 116, key: [67, 'major'], bar: 4, pickup: 1,
    notes: `D4/1 G4/1 G4/1.5 F#4/.5 G4/1 B4/1 B4/1 A4/1
      D5/1 D5/1 D5/1.5 C5/.5 B4/1 A4/1 B4/2
      D4/1 G4/1 G4/1.5 F#4/.5 G4/1 B4/1 B4/1 A4/1
      D5/1 A4/1 A4/1.5 F#4/.5 F#4/1 E4/1 D4/2`,
  },
  {
    id: 'auld', title: 'Auld Lang Syne', bpm: 96, key: [65, 'major'], bar: 4, pickup: 1,
    notes: `C4/1 F4/1.5 E4/.5 F4/1 A4/1 G4/1.5 F4/.5 G4/1 A4/1 F4/1.5 F4/.5 A4/1 C5/1 D5/3
      D5/1 C5/1.5 A4/.5 A4/1 F4/1 G4/1.5 F4/.5 G4/1 A4/1 F4/1.5 D4/.5 D4/1 C4/1 F4/3
      D5/1 C5/1.5 A4/.5 A4/1 F4/1 G4/1.5 F4/.5 G4/1 D5/1 C5/1.5 A4/.5 A4/1 C5/1 D5/3
      F5/1 C5/1.5 A4/.5 A4/1 F4/1 G4/1.5 F4/.5 G4/1 A4/1 F4/1.5 D4/.5 D4/1 C4/1 F4/3`,
  },
  {
    id: 'wenceslas', title: 'Good King Wenceslas', bpm: 120, key: [67, 'major'], bar: 4,
    notes: `G4/1 G4/1 G4/1 A4/1 G4/1 G4/1 D4/2 E4/1 D4/1 E4/1 F#4/1 G4/2 G4/2
      G4/1 G4/1 G4/1 A4/1 G4/1 G4/1 D4/2 E4/1 D4/1 E4/1 F#4/1 G4/2 G4/2
      D5/1 C5/1 B4/1 A4/1 B4/1 A4/1 G4/2 E4/1 D4/1 E4/1 F#4/1 G4/2 G4/2
      D4/1 D4/1 E4/1 F#4/1 G4/1 G4/1 A4/2 D5/1 C5/1 B4/1 A4/1 G4/2 C5/2 G4/4`,
  },
];
const SEMI = { C: 0, D: 2, E: 4, F: 5, G: 7, A: 9, B: 11 };
const midi = (name) => {
  const m = /^([A-G])(#|b)?(\d)$/.exec(name);
  if (!m) throw new Error(`bad note ${name}`);
  return 12 * (Number(m[3]) + 1) + SEMI[m[1]] + (m[2] === '#' ? 1 : m[2] === 'b' ? -1 : 0);
};
for (const s of SONGS) {
  const pass = s.notes.trim().split(/\s+/).map((x) => { const [n, b] = x.split('/'); return [midi(n), Number(b)]; });
  const passes = s.passes || 1;
  s.melody = Array.from({ length: passes }, () => pass).flat();
  // the words: [note index in the whole song, line]
  if (s.stanzas) s.lyrics = s.stanzas.slice(0, passes).flatMap((st, i) => st.map((line, j) => [i * pass.length + s.lines[j], line]));
  delete s.notes;
}
const SONG_BY_ID = new Map(SONGS.map((s) => [s.id, s]));
const GREEK = SONGS.filter((s) => s.greek).map((s) => s.id);

// Every haven owner's own song (user 12-16: "each player with a haven has a
// unique song"): an original carol-like tune composed from the door's key,
// the same every night. AABA like a carol: A ends on the dominant, the repeat
// and the last A come home to the tonic, B climbs. The clan sets the mood:
// darker clans in minor, the Toreador waltz, the Brujah and Gangrel run.
const MAJOR = [0, 2, 4, 5, 7, 9, 11];
const MINOR = [0, 2, 3, 5, 7, 8, 10];
const DARK = new Set(['nosferatu', 'lasombra', 'hecata', 'tzimisce', 'malkavian']);
const CLAN_BPM = { brujah: 138, gangrel: 132, toreador: 120, ventrue: 104, tremere: 112 };
const CELLS = {
  4: [[1, 1, 1, 1], [1, 1, 2], [2, 1, 1], [1.5, 0.5, 1, 1], [1, 0.5, 0.5, 1, 1], [0.5, 0.5, 1, 1, 1], [1, 1, 1, 0.5, 0.5]],
  3: [[1, 1, 1], [2, 1], [1.5, 0.5, 1], [1, 0.5, 0.5, 1], [0.5, 0.5, 1, 1]],
};
const ENDS = { 4: [[1, 1, 2], [2, 2], [1, 3]], 3: [[1, 2], [3]] }; // a phrase's last bar ends on a long note
const hashStr = (s) => { let h = 2166136261; for (const c of String(s)) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0; return h; };
const ownCache = new Map();
function hostSong(key, clan) {
  const c = String(clan || '').toLowerCase();
  const memo = `${key}|${c}`;
  if (ownCache.has(memo)) return ownCache.get(memo);
  const r = rng(hashStr(key));
  const pick = (a) => a[Math.floor(r() * a.length)];
  const minor = DARK.has(c) ? r() < 0.85 : r() < 0.15;
  const scale = minor ? MINOR : MAJOR;
  const meter = c === 'toreador' || r() < 0.25 ? 3 : 4;
  const tonic = pick([60, 62, 64, 65, 67, 57, 59]);
  const bpm = (CLAN_BPM[c] || 108 + Math.floor(r() * 24)) * (meter === 3 ? 1.15 : 1);
  const pitch = (d) => tonic + 12 * Math.floor(d / 7) + scale[((d % 7) + 7) % 7];
  // a walk over scale degrees, steered to `target` by the phrase's end
  let d = 0;
  const bar = (cell, target, left) => cell.map((beats) => {
    const pull = target - d;
    const step = left <= 2 && Math.abs(pull) > 0 ? Math.sign(pull) * Math.min(2, Math.abs(pull))
      : pick([1, 1, 1, -1, -1, -1, 0, 2, -2, 3, -3]);
    d = Math.max(-3, Math.min(9, d + step));
    return [d, beats];
  });
  const phrase = (start, end) => {
    d = start;
    const notes = [];
    for (let b = 0; b < 3; b += 1) notes.push(...bar(pick(CELLS[meter]), end, 3 - b));
    const last = pick(ENDS[meter]);
    notes.push(...bar(last.slice(0, -1), end, 1));
    notes.push([end, last[last.length - 1]]);
    d = end;
    return notes;
  };
  const a = phrase(0, 4);
  // the same phrase, coming home: its last two notes become re -> do, same length
  const [pen, fin] = a.slice(-2);
  const home = [...a.slice(0, -2), [1, pen[1]], [0, fin[1]]];
  const b = phrase(4, 4);
  const melody = [...a, ...home, ...b, ...home].map(([deg, beats]) => [pitch(deg), beats]);
  const song = { id: `h:${key}`, bpm: Math.round(bpm), melody, own: true, key: [tonic, minor ? 'minor' : 'major'], bar: meter };
  ownCache.set(memo, song);
  return song;
}
// A song by id: a carol, or a haven's own (`h:<door key>`; needs the owner's clan).
const songById = (id, clan) => (String(id).startsWith('h:') ? hostSong(String(id).slice(2), clan) : SONG_BY_ID.get(id) || null);

// ── Parts ──
// Four parts of one song, each its own chart. The melody as written; the
// second voice a third below in the song's key, a note per half bar (holds);
// the bass root and fifth of I / IV / V on the beats; the τρίγωνο on the beats,
// rolling through the melody's long notes.
const PARTS = [
  { id: 'melody', name: 'Μελωδία', icon: 'music_note' },
  { id: 'triangle', name: 'Τρίγωνο', icon: 'change_history' },
  { id: 'bass', name: 'Μπάσο', icon: 'graphic_eq' },
  { id: 'second', name: 'Δεύτερη φωνή', icon: 'queue_music' },
];
const PART_IDS = PARTS.map((p) => p.id);
const HOLD_BEATS = 1.5; // a melody / second-voice note this long is a hold
const ROLL_BEATS = 2;   // a melody note this long is a τρίγωνο roll

// The song's notes on beats: [{ p, b (beat it starts on), d (beats) }].
function onBeats(song) {
  let b = 0;
  return song.melody.map(([p, d]) => { const n = { p, b, d }; b += d; return n; });
}
const songBeats = (song) => song.melody.reduce((t, [, d]) => t + d, 0);
// Every pitch of the song's scale from C1 to C8, ascending.
function scaleOf(song) {
  const [tonic, mode] = song.key || [60, 'major'];
  const steps = mode === 'minor' ? MINOR : MAJOR;
  const pcs = new Set(steps.map((x) => (tonic + x) % 12));
  const out = [];
  for (let p = 24; p <= 108; p += 1) if (pcs.has(p % 12)) out.push(p);
  return out;
}
// Two scale steps below p (a diatonic third); a note outside the key snaps down first.
function thirdBelow(scale, p) {
  let i = scale.length - 1;
  while (i > 0 && scale[i] > p) i -= 1;
  const j = scale[i] === p ? i - 2 : i - 1;
  return scale[Math.max(0, j)];
}
// Bars from the pickup: [{ b, d, notes }], the song's notes grouped by the bar they start in.
function barsOf(song, notes) {
  const bar = song.bar || 4;
  const pickup = song.pickup || 0;
  const total = songBeats(song);
  const starts = pickup > 0 ? [0] : [];
  for (let x = pickup; x < total - 1e-9; x += bar) starts.push(x);
  return starts.map((b, i) => {
    const end = i + 1 < starts.length ? starts[i + 1] : total;
    return { b, d: end - b, notes: notes.filter((n) => n.b >= b - 1e-9 && n.b < end - 1e-9) };
  });
}
// The chord of a bar (I, IV or V, as a root above the tonic) from the melody notes in it, by length.
function chordOf(song, notes) {
  const [tonic, mode] = song.key || [60, 'major'];
  const third = mode === 'minor' ? 3 : 4;
  // [root, triad, bias]: home is favoured, then the dominant; the bar's first note counts twice
  const triads = [[0, [0, third, 7], 1], [5, [5, (5 + third) % 12, 0], 0], [7, [7, 11, 2], 0.4]];
  let best = triads[0];
  let bestScore = -1;
  for (const t of triads) {
    const score = t[2] + notes.reduce((sum, n, i) => sum + (t[1].includes(((n.p - tonic) % 12 + 12) % 12) ? n.d * (i === 0 ? 2 : 1) : 0), 0);
    if (score > bestScore + 1e-9) { best = t; bestScore = score; }
  }
  return best[0];
}
const partCache = new Map();
// A part's notes: [{ p (midi, 0 = the τρίγωνο), b, d, kind: 'tap'|'hold'|'roll' }].
function partNotes(song, part) {
  const memo = `${song.id}|${song.key?.join(',')}|${part}`;
  if (partCache.has(memo)) return partCache.get(memo);
  const mel = onBeats(song);
  let out;
  if (part === 'melody') {
    out = mel.map((n) => ({ ...n, kind: n.d >= HOLD_BEATS ? 'hold' : 'tap' }));
  } else if (part === 'second') {
    // a third below the melody, its short notes merged into notes of a beat or more (the longest one sets the pitch)
    const scale = scaleOf(song);
    out = [];
    let run = [];
    const flush = () => {
      if (!run.length) return;
      const d = run.reduce((t, n) => t + n.d, 0);
      const top = run.reduce((x, n) => (n.d > x.d ? n : x), run[0]);
      out.push({ p: thirdBelow(scale, top.p), b: run[0].b, d, kind: d >= HOLD_BEATS ? 'hold' : 'tap' });
      run = [];
    };
    for (const n of mel) {
      run.push(n);
      if (run.reduce((t, x) => t + x.d, 0) >= 1 - 1e-9) flush();
    }
    flush();
  } else if (part === 'bass') {
    // root and fifth of the bar's chord, alternating on its beats, low
    const [tonic] = song.key || [60, 'major'];
    const pulses = song.pulses || Array.from({ length: Math.ceil(song.bar || 4) }, (_, i) => i);
    out = [];
    for (const bar of barsOf(song, mel)) {
      const rootRel = chordOf(song, bar.notes.length ? bar.notes : mel.filter((n) => n.b <= bar.b && n.b + n.d > bar.b));
      let root = 43;
      while ((root - tonic - rootRel) % 12 !== 0) root += 1;
      const fifth = root + 7 <= 57 ? root + 7 : root - 5;
      const at = pulses.filter((x) => x < bar.d - 1e-9);
      at.forEach((x, i) => {
        const d = (i + 1 < at.length ? at[i + 1] : bar.d) - x;
        out.push({ p: i % 2 === 0 ? root : fifth, b: bar.b + x, d, kind: 'tap' });
      });
    }
  } else if (part === 'triangle') {
    // the beats, but a roll through every long melody note
    const pulses = song.pulses || Array.from({ length: Math.ceil(song.bar || 4) }, (_, i) => i);
    const rolls = mel.filter((n) => n.d >= ROLL_BEATS);
    const inRoll = (b) => rolls.some((r) => b >= r.b - 1e-9 && b < r.b + r.d - 1e-9);
    const beats = [];
    for (const bar of barsOf(song, mel)) for (const x of pulses) if (x < bar.d - 1e-9) beats.push(bar.b + x);
    out = [];
    for (const r of rolls) out.push({ p: 0, b: r.b, d: r.d, kind: 'roll' });
    for (let i = 0; i < beats.length; i += 1) {
      if (inRoll(beats[i])) continue;
      const next = beats.find((x) => x > beats[i] + 1e-9) ?? songBeats(song);
      out.push({ p: 0, b: beats[i], d: Math.min(next, rolls.find((r) => r.b > beats[i])?.b ?? next) - beats[i], kind: 'tap' });
    }
    out.sort((x, y) => x.b - y.b);
  } else {
    out = null;
  }
  partCache.set(memo, out);
  return out;
}

// ── Speeds ──
// Tempo and doubles (a second tile in another lane, tapped together). The
// player's stage comes from their tool tier; they may play slower for less.
// Practice opens every speed.
const SPEEDS = [
  { id: 0, name: 'Σιγανά', tempo: 0.8, chord: 0 },
  { id: 1, name: 'Κανονικά', tempo: 1, chord: 0.08 },
  { id: 2, name: 'Ζωηρά', tempo: 1.2, chord: 0.18 },
  { id: 3, name: 'Γρήγορα', tempo: 1.4, chord: 0.3 },
  { id: 4, name: 'Φρενίτιδα', tempo: 1.65, chord: 0.45 },
];
const STAGE_BY_TOOL = [0, 0, 1, 1, 2, 2, 3, 3, 4];
const stageFor = (tool) => STAGE_BY_TOOL[Math.max(0, Math.min(STAGE_BY_TOOL.length - 1, Number(tool) || 0))];
const SLOWER_PAY = 0.6; // each speed below your stage pays this much of the one above

const LANES = 4;
const LEAD_MS = 2200;      // the first tile reaches the line this long after the start
const ENCORE_TILES = 420;  // the encore loops the tune (each loop faster) until about this many tiles
const ENCORE_STEP = 0.12;  // +12% tempo per encore loop
const GAP_BEATS = 2;       // rest between loops
const SLACK_MS = 1500;     // network/clock slack when judging what had reached the line
const RUN_MAX_MS = 15 * 60 * 1000; // a run older than this can't be finished
const ROLL_TAP_MS = 150;   // a roll asks one tap per this long, 3 to 10 taps
const encoreLoops = (n) => Math.max(2, Math.min(8, Math.ceil(ENCORE_TILES / Math.max(1, n))));

// Seeded PRNG (mulberry32): the same seed always builds the same chart.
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

// The chart of one part: every tile { t (ms from start to the line), lane, len (ms),
// p (midi; 0 = τρίγωνο), k (loop: 0 = the song), b (beat in the song), kind, need (roll taps) }.
// Lanes follow the tune's direction (up = right), bouncing off the edges; a
// repeated note jumps lanes. Doubles put a second tile in another lane.
function chart(songOrId, speedId, seed, part = 'melody') {
  const song = typeof songOrId === 'string' ? SONG_BY_ID.get(songOrId) : songOrId;
  const speed = SPEEDS[speedId];
  if (!song || !speed || !PART_IDS.includes(part)) return null;
  const notes = partNotes(song, part);
  const r = rng(seed);
  const tiles = [];
  let lane = Math.floor(r() * LANES);
  let prev = null;
  let songTiles = 0;
  let songEnd = 0;
  let start = LEAD_MS;
  const total = songBeats(song);
  const loops = encoreLoops(notes.length);
  for (let k = 0; k <= loops; k += 1) {
    const beat = 60000 / (song.bpm * speed.tempo * (1 + ENCORE_STEP * k));
    for (const n of notes) {
      if (prev !== null) {
        const d = n.p - prev;
        let step = d === 0 ? (r() < 0.5 ? 1 : -1) * (1 + (r() < 0.3 ? 1 : 0)) : Math.sign(d) * (1 + (r() < 0.3 ? 1 : 0));
        if (lane + step < 0 || lane + step >= LANES) step = -step;
        lane = Math.max(0, Math.min(LANES - 1, lane + step));
      }
      prev = n.p;
      const t = Math.round(start + n.b * beat);
      const len = Math.round(n.d * beat);
      const tile = { t, lane, len, p: n.p, k, b: n.b, kind: n.kind };
      if (n.kind === 'roll') tile.need = Math.max(3, Math.min(10, Math.round(len / ROLL_TAP_MS)));
      tiles.push(tile);
      if (n.kind === 'tap' && (n.d >= 1 || part === 'triangle') && r() < speed.chord) {
        const other = (lane + 1 + Math.floor(r() * (LANES - 1))) % LANES; // never `lane`
        tiles.push({ t, lane: other, len, p: n.p === 0 ? 0 : part === 'bass' ? n.p + 12 : n.p - 12, k, b: n.b, kind: 'tap', dbl: 1 });
      }
    }
    if (k === 0) { songTiles = tiles.length; songEnd = Math.round(start + total * beat); }
    start += (total + GAP_BEATS) * beat;
  }
  return {
    tiles, song_tiles: songTiles, song_end_ms: songEnd, part, bpm: song.bpm, tempo: speed.tempo,
    lyrics: song.lyrics ? song.lyrics.map(([i, line]) => [onBeats(song)[i].b, line]) : null,
  };
}

function gradeFor(acc) {
  return GRADES.find(([, min]) => acc >= min)[0];
}
// Grades from the song's accuracy; an encore only after a B or better.
const GRADES = [['S', 0.97], ['A', 0.9], ['B', 0.75], ['C', 0.5], ['F', 0]];
const ENCORE_GRADES = new Set(['S', 'A', 'B']);

// The report judged by the server's clock. report.hit = the song tiles hit (indices
// into ch.tiles); a tile that had not reached the line by then can't count.
// mask = one character per song tile ('1' hit), kept for the performance.
function judge(ch, report, elapsed) {
  const int = (v) => Math.max(0, Math.floor(Number(v) || 0));
  const seen = new Set();
  for (const v of Array.isArray(report?.hit) ? report.hit.slice(0, ch.song_tiles * 2) : []) {
    const i = Number(v);
    if (Number.isInteger(i) && i >= 0 && i < ch.song_tiles && ch.tiles[i].t <= elapsed + SLACK_MS) seen.add(i);
  }
  const hits = seen.size;
  const acc = ch.song_tiles ? hits / ch.song_tiles : 0;
  const grade = gradeFor(acc);
  const reached = ch.tiles.filter((x) => x.k > 0 && x.t <= elapsed + SLACK_MS).length;
  const encoreOk = ENCORE_GRADES.has(grade) && elapsed + SLACK_MS >= ch.song_end_ms;
  const encore = encoreOk ? Math.min(int(report?.encore), reached) : 0;
  let mask = '';
  for (let i = 0; i < ch.song_tiles; i += 1) mask += seen.has(i) ? '1' : '0';
  return { hits, tiles: ch.song_tiles, acc, grade, encore, score: hits + encore, perfect: hits === ch.song_tiles, mask };
}

// What a part sounded like: the hit song tiles as [beat, beats, pitch], from
// its chart and mask. The performance and the accompaniment are built from these.
function heard(song, part, speed, seed, mask) {
  const ch = chart(song, speed, seed, part);
  if (!ch) return [];
  const out = [];
  for (let i = 0; i < ch.song_tiles; i += 1) {
    if (mask?.[i] !== '1') continue;
    const x = ch.tiles[i];
    out.push([x.b, Math.round((x.len / (60000 / (song.bpm * ch.tempo))) * 1000) / 1000, x.p, x.kind === 'roll' ? 1 : 0]);
  }
  return out;
}

// ── Pay ──
// Every song pays for what was played (user 12-16: "give the people snow for what they do"):
// minutes of production by grade, the first visit to a door tonight in full,
// any later song at that door REPEAT_SHARE of it, plus ENCORE_SECS per encore tile.
const GRADE_MIN = { S: 8, A: 6, B: 4, C: 2, F: 0.5 }; // F pays a crumb only past F_FLOOR accuracy
const F_FLOOR = 0.25;
const REPEAT_SHARE = 0.25;
const ENCORE_SECS = 3;
const NIGHT_CAP_SECS = 6 * 3600;                    // at most 6 h of production a night from carols
const REWARD_MIN = 100;                             // early players with no helpers still get something

// The host's Resources dots (-1 = Destitute) in three bands: 0 poor (Destitute
// to 1), 1 comfortable (2-3), 2 rich (4-5). The tip AND the treat follow the band,
// never the dots: a player who knows their own production could otherwise work
// the exact dots (or a Destitute flaw) back out of the snow paid.
const band = (res) => (res >= 4 ? 2 : res >= 2 ? 1 : 0);
const TIP_BY_BAND = [0.5, 1, 1.5];
const tip = (res) => TIP_BY_BAND[band(res)];

// The song's own pay in snow: minutes of production by grade (a later song at the same
// door tonight: REPEAT_SHARE of it) plus the encore, tipped, slower speeds pay
// less, never past the night's cap. `paidSecs` = production-seconds already paid tonight.
function reward({ perSec, grade, acc = 1, res, speed, stage, paidSecs, repeat = false, encore = 0 }) {
  if (grade === 'F' && !(acc >= F_FLOOR)) return { secs: 0, amount: 0 };
  const factor = SLOWER_PAY ** Math.max(0, stage - speed);
  const want = (GRADE_MIN[grade] * 60 * (repeat ? REPEAT_SHARE : 1) + (Number(encore) || 0) * ENCORE_SECS) * tip(res) * factor;
  return capped(perSec, want, paidSecs, Math.round(REWARD_MIN * tip(res) * factor));
}
function capped(perSec, want, paidSecs, floor = 0) {
  const secs = Math.max(0, Math.min(want, NIGHT_CAP_SECS - (Number(paidSecs) || 0)));
  if (!(secs > 0)) return { secs: 0, amount: 0 };
  return { secs, amount: Math.max(floor, Math.round(perSec * secs)) };
}

// ── The host's answer ──
// The door's treat for the whole παρέα, in production-minutes per singer:
// 'open' a treat, 'encore' ("Ξανά!", the host loved it) a bigger one,
// 'shut' nothing (the songs already paid). More voices, more treat.
const ANSWERS = ['open', 'encore', 'shut'];
const ANSWER_MIN = { open: 4, encore: 6, shut: 0 };
const PAREA_BONUS = 0.3; // +30% per extra caroller in the παρέα
const treatSecs = (answer, res, members) => (ANSWER_MIN[answer] || 0) * 60 * tip(res) * (1 + PAREA_BONUS * Math.max(0, members - 1));
const HOST_SECS = 3 * 60;   // the host earns 3 production-minutes for each παρέα answered...
const HOST_MAX = 15;        // ...for up to 15 a night
const OPEN_MS = 30 * 60e3;  // a παρέα waits this long for more voices, then sings with whoever came
const AUTO_MS = 45 * 60e3;  // a host who hasn't answered this long after: the door answers itself
// The lines a host picks from (no free text: nothing to moderate). The host
// speaks to the carollers; nothing gendered about anyone.
const HOST_LINES = {
  open: [
    'Καλώς τα! Περάστε να κεραστείτε.',
    'Ωραία τα είπατε. Χρόνια πολλά και του χρόνου!',
    'Μια στιγμή να βρω τα κεράσματα. Μη φύγετε!',
    'Τέτοια κάλαντα αξίζουν μελομακάρονα. Πάρτε κι από ένα για τον δρόμο.',
  ],
  encore: [
    'Ξανά! Ξανά! Τέτοια φωνή δεν ξανακούστηκε στη γειτονιά.',
    'Ανατρίχιασα. Και δεν ανατριχιάζω εύκολα.',
    'Ελάτε και του χρόνου. Και την άλλη βδομάδα, αν θέλετε.',
    'Τα ηχογράφησα. Θα τα ακούω ως το Πάσχα.',
  ],
  shut: [
    'Δεν είμαστε σπίτι. Ούτε αύριο.',
    'Το τρίγωνο χτυπάει ακόμα στο κεφάλι μου. Του χρόνου!',
    'Η πόρτα μένει κλειστή. Από μέσα ακούγεται μόνο ένα «καληνύχτα».',
    'Ευχαριστώ, αλλά ο σκύλος του γείτονα τα είπε καλύτερα.',
  ],
};
// A door that answers itself (an NPC, or a host who didn't answer in time): by how
// well the παρέα sang, the line chosen from the group id so it never changes.
function autoAnswer(acc, groupId) {
  const answer = acc >= 0.9 ? 'encore' : acc >= 0.45 ? 'open' : 'shut';
  return { answer, line: Number(groupId) % HOST_LINES[answer].length };
}
const answerGrade = (acc) => gradeFor(acc);

// ── The city goal ──
// Every song sung tonight (graded C or better, practice aside) lights the
// Christmas tree at Σύνταγμα; each tier lit pays everyone who sang tonight.
const GOAL_TIERS = [{ at: 40, min: 5 }, { at: 100, min: 10 }, { at: 200, min: 20 }];
const GOAL_GRADES = ['S', 'A', 'B', 'C'];

// Resources dots on a sheet (characters / npcs .sheet): the backgrounds and
// merits lists hold { id, name, dots }; Resources can be taken more than once.
// Destitute (a flaw) counts as -1. Server-only: never sent to a client.
function resourcesOf(rawSheet, npc = false) {
  let sheet = rawSheet;
  if (typeof sheet === 'string') { try { sheet = JSON.parse(sheet); } catch { sheet = null; } }
  const lists = [sheet?.backgrounds, sheet?.advantages?.merits, sheet?.advantages?.flaws, sheet?.merits, sheet?.flaws].filter(Array.isArray);
  let dots = 0;
  let found = false;
  for (const list of lists) {
    for (const e of list) {
      const key = `${e?.id || ''} ${e?.name || ''}`.toLowerCase();
      if (key.includes('destitute')) return -1;
      if (/(^|_|\s)resources($|\s)/.test(key)) { dots += Number(e.dots) || 0; found = true; }
    }
  }
  if (!found) return npc ? 2 : 0; // NPCs usually aren't written out in full: average means
  return Math.max(0, Math.min(5, dots));
}

// The song the host asks for tonight (the player may change it): a Greek κάλαντα, mostly.
function songFor(key, night) {
  let h = 0;
  for (const c of `${key}|${night}`) h = (Math.imul(h, 31) + c.charCodeAt(0)) >>> 0;
  return h % 3 ? GREEK[h % GREEK.length] : SONGS[h % SONGS.length].id;
}

// What a door that answers itself says. Names are always the subject, never
// after an article, and nothing gendered about anyone (snow game wording rule).
const LINES = {
  good: [
    (n) => `${n} ανοίγει την πόρτα πριν τελειώσει το τραγούδι και χειροκροτεί.`,
    (n) => `${n} ζητάει να τα ξαναπείτε. Μετά κλείνει την πόρτα, συγκινημένα.`,
    (n) => `${n} λέει ότι τέτοια κάλαντα είχε να ακούσει από τον 19ο αιώνα.`,
    (n) => `${n} ανάβει τα φωτάκια στο παράθυρο, μόνο για εσάς.`,
  ],
  ok: [
    (n) => `${n} ανοίγει μια χαραμάδα, ακούει ως το τέλος και σας δίνει κάτι για να φύγετε.`,
    (n) => `${n} χαμογελάει ευγενικά. Τα κάλαντα ήταν... κάλαντα.`,
    (n) => `${n} μετράει τις φάλτσες νότες στα δάχτυλα. Δεν φτάνουν τα δάχτυλα.`,
  ],
  bad: [
    (n) => `${n} κοιτάει από το ματάκι και κάνει πως δεν είναι σπίτι.`,
    (n) => `${n} ανοίγει, ακούει δύο δευτερόλεπτα και ξανακλείνει. Το τρίγωνο μένει στο πόμολο.`,
    (n) => `${n} σβήνει τα φώτα. Ο σκύλος του γείτονα αρχίζει να ουρλιάζει.`,
  ],
  clan: {
    nosferatu: (n) => `Η πόρτα τρίζει. Από το σκοτάδι, ${n} δίνει τα κεράσματα με ένα χέρι που δεν θέλετε να ξαναδείτε.`,
    malkavian: (n) => `${n} άνοιξε την πόρτα του γείτονα και έδωσε τα κεράσματα από εκεί. Ήξερε ότι θα έρθετε.`,
    toreador: (n) => `${n} δακρύζει. Η τρίτη νότα ήταν τέχνη, λέει. Οι άλλες λιγότερο.`,
    ventrue: (n) => `${n} κόβει απόδειξη για το φιλοδώρημα. Θεωρημένη.`,
    brujah: (n) => `${n} ανοίγει με μια μπύρα στο χέρι και ζητάει την επόμενη φορά κάτι πιο πανκ.`,
    gangrel: (n) => `${n} γρυλίζει. Δίνει τα κεράσματα. Ξαναγρυλίζει.`,
    tremere: (n) => `${n} ηχογραφεί τα κάλαντα «για έρευνα» και δίνει κεράσματα με τη σφραγίδα της Chantry.`,
    lasombra: (n) => `Μια σκιά ανοίγει την πόρτα. ${n} δεν φαίνεται πουθενά, αλλά τα κεράσματα είναι στο χαλάκι.`,
    hecata: (n) => `${n} ανοίγει με ένα φτυάρι στο χέρι. «Δεν είναι αυτό που νομίζετε.»`,
    ministry: (n) => `${n} προσφέρει κάτι «πιο δυνατό» από μελομακάρονα. Λέτε ευχαριστώ και φεύγετε γρήγορα.`,
    'banu haqim': (n) => `${n} ζυγίζει τα κεράσματα με ακρίβεια γραμμαρίου. Δίκαια, όπως πάντα.`,
    ravnos: (n) => `${n} δίνει τα κεράσματα. Στη γωνία είναι φύλλα. Όταν γυρνάτε, είναι πάλι κεράσματα.`,
    tzimisce: (n) => `${n} σας δέχεται στο κατώφλι, όπως ορίζει η φιλοξενία. Μέσα δεν μπαίνει κανείς.`,
  },
};
// Treats in three bands (the exact Resources stay private).
const TREATS = [
  ['μια μπαγιάτικη δίπλα', 'ένα μανταρίνι', 'ένα κέρμα των δέκα λεπτών'],
  ['κουραμπιέδες', 'μελομακάρονα', 'ένα πιάτο λουκουμάδες'],
  ['έναν φάκελο με χαρτονομίσματα', 'ένα χρυσό φλουρί', 'ένα κουτί σοκολατάκια από το Κολωνάκι'],
];
const pick = (a, r = Math.random) => a[Math.floor(r() * a.length)];
// A seeded pick (the same group always reads the same line and treat).
const seeded = (seed) => rng(hashStr(seed));
function doorLine(name, clan, grade, r = Math.random) {
  if (grade === 'F') return pick(LINES.bad, r)(name);
  const own = LINES.clan[String(clan || '').toLowerCase()];
  if (own && (grade === 'S' || grade === 'A' || r() < 0.5)) return own(name);
  return pick(grade === 'S' || grade === 'A' ? LINES.good : LINES.ok, r)(name);
}
function treatFor(res, r = Math.random) {
  return pick(TREATS[band(res)], r);
}

module.exports = {
  SONGS, SONG_BY_ID, GREEK, SPEEDS, LANES, PARTS, PART_IDS, stageFor, chart, judge, heard, partNotes, gradeFor, reward, capped, tip, band,
  resourcesOf, songFor, doorLine, treatFor, seeded, hostSong, songById, GRADE_MIN, NIGHT_CAP_SECS, REPEAT_SHARE, ENCORE_SECS, RUN_MAX_MS,
  LEAD_MS, ANSWERS, ANSWER_MIN, PAREA_BONUS, treatSecs, HOST_SECS, HOST_MAX, OPEN_MS, AUTO_MS, HOST_LINES, autoAnswer, answerGrade,
  GOAL_TIERS, GOAL_GRADES,
};
