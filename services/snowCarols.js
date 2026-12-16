// services/snowCarols.js
//
// Κάλαντα: the snow game's rhythm game (routes/snow.js /api/snow/carols,
// front/src/components/SnowCarols.jsx), open only on the Athens dates in
// app_settings snow_carol_days (Admin > Snow / the admin Calendar). The player
// goes from haven to haven (domain_claims owners: active player characters and
// public NPCs), knocks, and plays a carol Piano-Tiles style: tiles fall down 4
// lanes and every tap plays the next note of the tune, with a triangle ting.
// A clean song earns an encore ("Ξανά!"): the tune loops faster until the first
// miss. The host's treat = minutes of the player's own production, tipped by
// the host's Resources (read here only, never sent to anyone), paid once per
// haven per night, capped per night. Speed scales with the player's tool tier.
//
// The server builds the chart (deterministic from song, speed and seed) and
// re-builds it to judge the report: hits can't exceed the tiles that had
// reached the line by the server's clock. A perfect bot is capped, not banned.
// Pure functions: tests in tests/snowCarols.test.js.

// Public-domain melodies only ("pitch/beats", a beat = a quarter note), written
// from memory: the user listens through and reports wrong notes. No copyrighted
// songs (Rudolph, White Christmas, Last Christmas, Jingle Bell Rock...).
const SONGS = [
  {
    id: 'jingle', title: 'Jingle Bells', bpm: 132,
    notes: `E4/1 E4/1 E4/2 E4/1 E4/1 E4/2 E4/1 G4/1 C4/1.5 D4/.5 E4/4
      F4/1 F4/1 F4/1.5 F4/.5 F4/1 E4/1 E4/1 E4/.5 E4/.5 E4/1 D4/1 D4/1 E4/1 D4/2 G4/2
      E4/1 E4/1 E4/2 E4/1 E4/1 E4/2 E4/1 G4/1 C4/1.5 D4/.5 E4/4
      F4/1 F4/1 F4/1.5 F4/.5 F4/1 E4/1 E4/1 E4/.5 E4/.5 G4/1 G4/1 F4/1 D4/1 C4/4`,
  },
  {
    id: 'silent', title: 'Άγια Νύχτα (Silent Night)', bpm: 76,
    notes: `G4/.75 A4/.25 G4/.5 E4/1.5 G4/.75 A4/.25 G4/.5 E4/1.5
      D5/1 D5/.5 B4/1.5 C5/1 C5/.5 G4/1.5
      A4/1 A4/.5 C5/.75 B4/.25 A4/.5 G4/.75 A4/.25 G4/.5 E4/1.5
      A4/1 A4/.5 C5/.75 B4/.25 A4/.5 G4/.75 A4/.25 G4/.5 E4/1.5
      D5/1 D5/.5 F5/.75 D5/.25 B4/.5 C5/1.5 E5/1.5
      C5/.75 G4/.25 E4/.5 G4/.75 F4/.25 D4/.5 C4/3`,
  },
  {
    id: 'wish', title: 'We Wish You a Merry Christmas', bpm: 126,
    notes: `D4/1 G4/1 G4/.5 A4/.5 G4/.5 F#4/.5 E4/1 E4/1 E4/1
      A4/1 A4/.5 B4/.5 A4/.5 G4/.5 F#4/1 D4/1 D4/1
      B4/1 B4/.5 C5/.5 B4/.5 A4/.5 G4/1 E4/1 D4/.5 D4/.5 E4/1 A4/1 F#4/1 G4/2
      D4/1 G4/1 G4/1 G4/1 F#4/2 F#4/1 G4/1 F#4/1 E4/1 D4/2
      A4/1 B4/1 A4/1 G4/1 D5/1 D4/1 D4/.5 D4/.5 E4/1 A4/1 F#4/1 G4/3`,
  },
  {
    id: 'deck', title: 'Deck the Halls', bpm: 120,
    notes: `G4/1.5 F4/.5 E4/1 D4/1 C4/1 D4/1 E4/1 C4/1 D4/.5 E4/.5 F4/.5 D4/.5 E4/1.5 D4/.5 C4/1 B3/1 C4/2
      G4/1.5 F4/.5 E4/1 D4/1 C4/1 D4/1 E4/1 C4/1 D4/.5 E4/.5 F4/.5 D4/.5 E4/1.5 D4/.5 C4/1 B3/1 C4/2
      D4/1.5 E4/.5 F4/1 D4/1 E4/1.5 F4/.5 G4/1 D4/1 E4/.5 F#4/.5 G4/1 A4/.5 B4/.5 C5/1 B4/1 A4/1 G4/2
      G4/1.5 F4/.5 E4/1 D4/1 C4/1 D4/1 E4/1 C4/1 A4/.5 A4/.5 A4/.5 A4/.5 G4/1.5 F4/.5 E4/1 D4/1 C4/2`,
  },
  {
    id: 'joy', title: 'Joy to the World', bpm: 108,
    notes: `C5/2 B4/1.5 A4/.5 G4/3 F4/1 E4/2 D4/2 C4/3
      G4/1 A4/3 A4/1 B4/3 B4/1 C5/3
      C5/1 C5/1 B4/1 A4/1 G4/1 G4/1.5 F4/.5 E4/1
      C5/1 C5/1 B4/1 A4/1 G4/1 G4/1.5 F4/.5 E4/1
      E4/1 E4/1 E4/1 E4/1 E4/.5 F4/.5 G4/3 F4/.5 E4/.5 D4/1 D4/1 D4/1 D4/.5 E4/.5 F4/3
      E4/.5 D4/.5 C4/1 C5/2 A4/1 G4/1.5 F4/.5 E4/1 F4/1 E4/2 D4/2 C4/4`,
  },
  {
    id: 'faithful', title: 'O Come, All Ye Faithful', bpm: 112,
    notes: `G4/1 G4/2 D4/1 G4/1 A4/2 D4/2 B4/1 A4/1 B4/1 C5/1 B4/2 A4/1 G4/1
      G4/2 F#4/1 E4/1 F#4/1 G4/1 A4/1 B4/1 F#4/2 E4/1.5 D4/.5 D4/3
      G4/1 G4/1 F#4/1 G4/1 A4/1 G4/2 D4/1 B4/1 B4/1 A4/1 B4/1 C5/1 B4/2
      A4/1 B4/1 C5/1 B4/1 A4/1 G4/1 F#4/2 G4/1 C5/1 B4/2 A4/1.5 G4/.5 G4/4`,
  },
  {
    id: 'hark', title: 'Hark! The Herald Angels Sing', bpm: 116,
    notes: `D4/1 G4/1 G4/1.5 F#4/.5 G4/1 B4/1 B4/1 A4/1
      D5/1 D5/1 D5/1.5 C5/.5 B4/1 A4/1 B4/2
      D4/1 G4/1 G4/1.5 F#4/.5 G4/1 B4/1 B4/1 A4/1
      D5/1 A4/1 A4/1.5 F#4/.5 F#4/1 E4/1 D4/2`,
  },
  {
    id: 'auld', title: 'Auld Lang Syne', bpm: 96,
    notes: `C4/1 F4/1.5 E4/.5 F4/1 A4/1 G4/1.5 F4/.5 G4/1 A4/1 F4/1.5 F4/.5 A4/1 C5/1 D5/3
      D5/1 C5/1.5 A4/.5 A4/1 F4/1 G4/1.5 F4/.5 G4/1 A4/1 F4/1.5 D4/.5 D4/1 C4/1 F4/3
      D5/1 C5/1.5 A4/.5 A4/1 F4/1 G4/1.5 F4/.5 G4/1 D5/1 C5/1.5 A4/.5 A4/1 C5/1 D5/3
      F5/1 C5/1.5 A4/.5 A4/1 F4/1 G4/1.5 F4/.5 G4/1 A4/1 F4/1.5 D4/.5 D4/1 C4/1 F4/3`,
  },
  {
    id: 'wenceslas', title: 'Good King Wenceslas', bpm: 120,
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
  s.melody = s.notes.trim().split(/\s+/).map((x) => { const [n, b] = x.split('/'); return [midi(n), Number(b)]; });
  delete s.notes;
}
const SONG_BY_ID = new Map(SONGS.map((s) => [s.id, s]));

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
  const song = { id: `h:${key}`, bpm: Math.round(bpm), melody, own: true };
  ownCache.set(memo, song);
  return song;
}
// A song by id: a carol, or a haven's own (`h:<door key>`; needs the owner's clan).
const songById = (id, clan) => (String(id).startsWith('h:') ? hostSong(String(id).slice(2), clan) : SONG_BY_ID.get(id) || null);

// Speeds: tempo and chords (a second tile an octave down, tapped together).
// The player's stage comes from their tool tier; they may play slower for less.
const SPEEDS = [
  { id: 0, name: 'Σιγανά', tempo: 0.8, chord: 0 },
  { id: 1, name: 'Κανονικά', tempo: 1, chord: 0 },
  { id: 2, name: 'Ζωηρά', tempo: 1.2, chord: 0.15 },
  { id: 3, name: 'Γρήγορα', tempo: 1.4, chord: 0.3 },
  { id: 4, name: 'Φρενίτιδα', tempo: 1.65, chord: 0.45 },
];
const STAGE_BY_TOOL = [0, 0, 1, 1, 2, 2, 3, 3, 4];
const stageFor = (tool) => STAGE_BY_TOOL[Math.max(0, Math.min(STAGE_BY_TOOL.length - 1, Number(tool) || 0))];
const SLOWER_PAY = 0.6; // each speed below your stage pays this much of the one above

const LANES = 4;
const LEAD_MS = 2200;      // the first tile reaches the line this long after the start
const ENCORE_LOOPS = 8;    // the tune after the song, each loop faster
const ENCORE_STEP = 0.12;  // +12% tempo per encore loop
const GAP_BEATS = 2;       // rest between loops
const SLACK_MS = 1500;     // network/clock slack when judging what had reached the line
const RUN_MAX_MS = 15 * 60 * 1000; // a run older than this can't be finished

// Grades from the song's accuracy; an encore only after a B or better.
const GRADES = [['S', 0.97], ['A', 0.9], ['B', 0.75], ['C', 0.5], ['F', 0]];
const ENCORE_GRADES = new Set(['S', 'A', 'B']);
// Every song pays for what was played (user 12-16: "give the people snow for what they do"):
// minutes of production by grade, the first visit to a door tonight in full,
// any later song at that door REPEAT_SHARE of it, plus ENCORE_SECS per encore tile.
const GRADE_MIN = { S: 8, A: 6, B: 4, C: 2, F: 0.5 }; // F pays a crumb only past F_FLOOR accuracy
const F_FLOOR = 0.25;
const REPEAT_SHARE = 0.25;
const ENCORE_SECS = 3;
const NIGHT_CAP_SECS = 6 * 3600;                    // at most 6 h of production a night from carols
const REWARD_MIN = 100;                             // early players with no helpers still get something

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

// The chart: every tile { t (ms from start to the line), lane, len (ms), p (midi), k (loop: 0 = the song) }.
// Lanes follow the tune's direction (up = right), bouncing off the edges, a
// repeated note jumps lanes. Chords put a second tile, an octave down, in another lane.
function chart(songOrId, speedId, seed) {
  const song = typeof songOrId === 'string' ? SONG_BY_ID.get(songOrId) : songOrId;
  const speed = SPEEDS[speedId];
  if (!song || !speed) return null;
  const r = rng(seed);
  const tiles = [];
  let t = LEAD_MS;
  let lane = Math.floor(r() * LANES);
  let prev = null;
  let songTiles = 0;
  let songEnd = 0;
  for (let k = 0; k <= ENCORE_LOOPS; k += 1) {
    const beat = 60000 / (song.bpm * speed.tempo * (1 + ENCORE_STEP * k));
    for (const [p, beats] of song.melody) {
      if (prev !== null) {
        const d = p - prev;
        let step = d === 0 ? (r() < 0.5 ? 1 : -1) * (1 + (r() < 0.3 ? 1 : 0)) : Math.sign(d) * (1 + (r() < 0.3 ? 1 : 0));
        if (lane + step < 0 || lane + step >= LANES) step = -step;
        lane = Math.max(0, Math.min(LANES - 1, lane + step));
      }
      prev = p;
      const len = Math.round(beats * beat);
      tiles.push({ t: Math.round(t), lane, len, p, k });
      if (beats >= 1 && r() < speed.chord) {
        const other = (lane + 1 + Math.floor(r() * (LANES - 1))) % LANES; // never `lane`
        tiles.push({ t: Math.round(t), lane: other, len, p: p - 12, k });
      }
      t += beats * beat;
    }
    if (k === 0) { songTiles = tiles.length; songEnd = Math.round(t); }
    t += GAP_BEATS * beat;
  }
  return { tiles, song_tiles: songTiles, song_end_ms: songEnd };
}

function gradeFor(acc) {
  return GRADES.find(([, min]) => acc >= min)[0];
}

// The report judged by the server's clock: { hits (song tiles hit), encore
// (encore tiles hit before the first miss) } after `elapsed` ms of the run.
function judge(ch, report, elapsed) {
  const int = (v) => Math.max(0, Math.floor(Number(v) || 0));
  const reached = ch.tiles.filter((x) => x.t <= elapsed + SLACK_MS);
  const reachedSong = reached.filter((x) => x.k === 0).length;
  const hits = Math.min(int(report?.hits), ch.song_tiles, reachedSong);
  const acc = ch.song_tiles ? hits / ch.song_tiles : 0;
  const grade = gradeFor(acc);
  const encoreOk = ENCORE_GRADES.has(grade) && elapsed + SLACK_MS >= ch.song_end_ms;
  const encore = encoreOk ? Math.min(int(report?.encore), reached.length - reachedSong) : 0;
  return { hits, tiles: ch.song_tiles, acc, grade, encore, score: hits + encore, perfect: hits === ch.song_tiles };
}

// The host's Resources dots (-1 = Destitute) in three bands: 0 poor (Destitute
// to 1), 1 comfortable (2-3), 2 rich (4-5). The tip AND the treat follow the band,
// never the dots: a player who knows their own production could otherwise work
// the exact dots (or a Destitute flaw) back out of the snow paid.
const band = (res) => (res >= 4 ? 2 : res >= 2 ? 1 : 0);
const TIP_BY_BAND = [0.5, 1, 1.5];
const tip = (res) => TIP_BY_BAND[band(res)];

// The treat in snow: minutes of production by grade (a later song at the same
// door tonight: REPEAT_SHARE of it) plus the encore, tipped, slower speeds pay
// less, never past the night's cap. `paidSecs` = production-seconds already paid tonight.
function reward({ perSec, grade, acc = 1, res, speed, stage, paidSecs, repeat = false, encore = 0 }) {
  if (grade === 'F' && !(acc >= F_FLOOR)) return { secs: 0, amount: 0 };
  const factor = SLOWER_PAY ** Math.max(0, stage - speed);
  const want = (GRADE_MIN[grade] * 60 * (repeat ? REPEAT_SHARE : 1) + (Number(encore) || 0) * ENCORE_SECS) * tip(res) * factor;
  const secs = Math.max(0, Math.min(want, NIGHT_CAP_SECS - (Number(paidSecs) || 0)));
  if (!(secs > 0)) return { secs: 0, amount: 0 };
  return { secs, amount: Math.max(Math.round(REWARD_MIN * tip(res) * factor), Math.round(perSec * secs)) };
}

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

// The song the host asks for tonight (the player may change it).
function songFor(key, night) {
  let h = 0;
  for (const c of `${key}|${night}`) h = (Math.imul(h, 31) + c.charCodeAt(0)) >>> 0;
  return SONGS[h % SONGS.length].id;
}

// What the host says when the door opens. Names are always the subject, never
// after an article, and nothing gendered about anyone (snow game wording rule).
const LINES = {
  good: [
    (n) => `${n} ανοίγει την πόρτα πριν τελειώσει το τραγούδι και χειροκροτεί.`,
    (n) => `${n} ζητάει να τα ξαναπείς. Μετά κλείνει την πόρτα, συγκινημένα.`,
    (n) => `${n} λέει ότι τέτοια κάλαντα είχε να ακούσει από τον 19ο αιώνα.`,
    (n) => `${n} ανάβει τα φωτάκια στο παράθυρο, μόνο για σένα.`,
  ],
  ok: [
    (n) => `${n} ανοίγει μια χαραμάδα, ακούει ως το τέλος και σου δίνει κάτι για να φύγεις.`,
    (n) => `${n} χαμογελάει ευγενικά. Τα κάλαντα ήταν... κάλαντα.`,
    (n) => `${n} μετράει τις φάλτσες νότες στα δάχτυλα. Δεν φτάνουν τα δάχτυλα.`,
  ],
  bad: [
    (n) => `${n} κοιτάει από το ματάκι και κάνει πως δεν είναι σπίτι.`,
    (n) => `${n} ανοίγει, ακούει δύο δευτερόλεπτα και ξανακλείνει. Το τρίγωνο μένει στο πόμολο.`,
    (n) => `${n} σβήνει τα φώτα. Ο σκύλος του γείτονα αρχίζει να ουρλιάζει.`,
  ],
  clan: {
    nosferatu: (n) => `Η πόρτα τρίζει. Από το σκοτάδι, ${n} σου δίνει τα κεράσματα με ένα χέρι που δεν θες να ξαναδείς.`,
    malkavian: (n) => `${n} άνοιξε την πόρτα του γείτονα και σου έδωσε τα κεράσματα από εκεί. Ήξερε ότι θα έρθεις.`,
    toreador: (n) => `${n} δακρύζει. Η τρίτη νότα ήταν τέχνη, λέει. Οι άλλες λιγότερο.`,
    ventrue: (n) => `${n} σου κόβει απόδειξη για το φιλοδώρημα. Θεωρημένη.`,
    brujah: (n) => `${n} ανοίγει με μια μπύρα στο χέρι και ζητάει την επόμενη φορά κάτι πιο πανκ.`,
    gangrel: (n) => `${n} γρυλίζει. Σου δίνει τα κεράσματα. Ξαναγρυλίζει.`,
    tremere: (n) => `${n} ηχογραφεί τα κάλαντα «για έρευνα» και σου δίνει κεράσματα με τη σφραγίδα της Chantry.`,
    lasombra: (n) => `Μια σκιά ανοίγει την πόρτα. ${n} δεν φαίνεται πουθενά, αλλά τα κεράσματα είναι στο χαλάκι.`,
    hecata: (n) => `${n} ανοίγει με ένα φτυάρι στο χέρι. «Δεν είναι αυτό που νομίζεις.»`,
    ministry: (n) => `${n} σου προσφέρει κάτι «πιο δυνατό» από μελομακάρονα. Λες ευχαριστώ και φεύγεις γρήγορα.`,
    'banu haqim': (n) => `${n} ζυγίζει τα κεράσματα με ακρίβεια γραμμαρίου. Δίκαια, όπως πάντα.`,
    ravnos: (n) => `${n} σου δίνει τα κεράσματα. Όταν φτάνεις στη γωνία, είναι φύλλα. Όταν γυρνάς, είναι πάλι κεράσματα.`,
    tzimisce: (n) => `${n} σε δέχεται στο κατώφλι, όπως ορίζει η φιλοξενία. Μέσα δεν μπαίνει κανείς.`,
  },
};
// Treats in three bands (the exact Resources stay private).
const TREATS = [
  ['μια μπαγιάτικη δίπλα', 'ένα μανταρίνι', 'ένα κέρμα των δέκα λεπτών'],
  ['κουραμπιέδες', 'μελομακάρονα', 'ένα πιάτο λουκουμάδες'],
  ['έναν φάκελο με χαρτονομίσματα', 'ένα χρυσό φλουρί', 'ένα κουτί σοκολατάκια από το Κολωνάκι'],
];
const pick = (a, r = Math.random) => a[Math.floor(r() * a.length)];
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
  SONGS, SONG_BY_ID, SPEEDS, LANES, stageFor, chart, judge, gradeFor, reward, tip, resourcesOf, songFor, doorLine, treatFor,
  hostSong, songById, GRADE_MIN, NIGHT_CAP_SECS, REPEAT_SHARE, ENCORE_SECS, RUN_MAX_MS, LEAD_MS, ENCORE_LOOPS,
};
