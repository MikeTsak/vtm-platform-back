// tests/snowCarols.test.js — Κάλαντα (the snow game's rhythm game): pure rules.
const c = require('../services/snowCarols');

const allHits = (ch) => [...Array(ch.song_tiles).keys()];

describe('snow carols rules', () => {
  it('every song parses and builds a chart for every part', () => {
    expect(c.SONGS.length).toBeGreaterThanOrEqual(10);
    for (const s of c.SONGS) {
      expect(s.melody.length).toBeGreaterThan(20);
      for (const [p, beats] of s.melody) { expect(p).toBeGreaterThan(40); expect(beats).toBeGreaterThan(0); }
      expect(c.chart(s.id, 0, 7).song_tiles).toBe(s.melody.length); // the melody, no doubles at the slowest speed
      for (const part of c.PART_IDS) {
        const ch = c.chart(s.id, 2, 7, part);
        expect(ch.song_tiles).toBeGreaterThan(10);
        expect(ch.tiles.every((x) => x.lane >= 0 && x.lane < c.LANES && x.len > 0)).toBe(true);
        expect(ch.tiles.slice(0, ch.song_tiles).every((x, i, a) => i === 0 || x.t >= a[i - 1].t)).toBe(true); // in time order
      }
    }
  });

  it('the Greek κάλαντα: every pass is whole bars, their words line up with notes, the host asks for them first', () => {
    for (const id of ['kalin', 'kerkyra', 'thraki']) {
      const s = c.SONG_BY_ID.get(id);
      expect(s.greek).toBe(true);
      const pass = s.melody.length / s.passes;
      expect(Number.isInteger(pass)).toBe(true);
      const beats = s.melody.slice(0, pass).reduce((t, [, d]) => t + d, 0);
      expect(beats % s.bar).toBeCloseTo(0); // pickup + bars, the last bar short by the pickup
      expect(s.lyrics.length).toBe(s.passes * s.lines.length);
      expect(s.lyrics.every(([i]) => i >= 0 && i < s.melody.length)).toBe(true);
      const ch = c.chart(id, 1, 3);
      expect(ch.lyrics[0]).toEqual([0, s.stanzas[0][0]]);
    }
    // Καλήν εσπέραν: the pickup G A B in eighths, then C
    expect(c.SONG_BY_ID.get('kalin').melody.slice(0, 4)).toEqual([[67, 0.5], [69, 0.5], [71, 0.5], [72, 1]]);
    const asked = ['c:1', 'c:2', 'c:3', 'c:4', 'c:5', 'c:6', 'n:7', 'n:8', 'n:9'].map((k) => c.songFor(k, '2026-12-24'));
    expect(asked.filter((id) => c.GREEK.includes(id)).length).toBeGreaterThan(asked.length / 2);
  });

  it('the parts: τρίγωνο rolls, holds, a low bass, a second voice under the melody', () => {
    const s = c.SONG_BY_ID.get('kalin');
    const tri = c.partNotes(s, 'triangle');
    expect(tri.every((n) => n.p === 0)).toBe(true);
    expect(tri.some((n) => n.kind === 'roll')).toBe(true);
    const bass = c.partNotes(s, 'bass');
    expect(bass.every((n) => n.p >= 36 && n.p <= 57)).toBe(true);
    expect(bass[2].p % 12).toBe(0); // bar one: C, as the score's chord
    const mel = c.partNotes(s, 'melody');
    expect(mel.some((n) => n.kind === 'hold')).toBe(true);
    const second = c.partNotes(s, 'second');
    for (const n of second) {
      const over = mel.find((m) => m.b <= n.b + 1e-9 && m.b + m.d > n.b);
      expect(n.p).toBeLessThan(over.p + 1); // below (or at) the melody sounding then
    }
    // every second-voice pitch is in C major
    expect(second.every((n) => [0, 2, 4, 5, 7, 9, 11].includes(n.p % 12))).toBe(true);
    const roll = c.chart('kalin', 1, 5, 'triangle').tiles.find((x) => x.kind === 'roll');
    expect(roll.need).toBeGreaterThanOrEqual(3);
    expect(roll.need).toBeLessThanOrEqual(10);
    expect(c.chart('kalin', 1, 5, 'tuba')).toBeNull();
  });

  it('the same seed builds the same chart, another seed other lanes', () => {
    expect(c.chart('jingle', 3, 42)).toEqual(c.chart('jingle', 3, 42));
    expect(c.chart('jingle', 3, 42).tiles.map((x) => x.lane)).not.toEqual(c.chart('jingle', 3, 43).tiles.map((x) => x.lane));
    expect(c.chart('nope', 1, 1)).toBeNull();
    expect(c.chart('jingle', 9, 1)).toBeNull();
  });

  it('faster speeds add doubles and shorten the song; encores speed up', () => {
    const slow = c.chart('deck', 0, 5);
    const fast = c.chart('deck', 4, 5);
    expect(fast.song_tiles).toBeGreaterThan(slow.song_tiles);
    expect(fast.song_end_ms).toBeLessThan(slow.song_end_ms);
    const firstOf = (ch, k) => ch.tiles.find((x) => x.k === k);
    const loopLen = (k) => firstOf(slow, k + 1).t - firstOf(slow, k).t;
    expect(loopLen(2)).toBeLessThan(loopLen(1));
  });

  it('judges the hit tiles by the server clock', () => {
    const ch = c.chart('jingle', 1, 9);
    const end = ch.song_end_ms + 2000;
    const full = c.judge(ch, { hit: allHits(ch), encore: 1e6 }, end);
    expect(full).toMatchObject({ hits: ch.song_tiles, grade: 'S', perfect: true });
    expect(full.mask).toBe('1'.repeat(ch.song_tiles));
    // encore tiles only up to what had reached the line
    expect(full.encore).toBe(ch.tiles.filter((x) => x.k > 0 && x.t <= end + 1500).length);
    // three seconds in: only the first few tiles can have been hit
    const early = c.judge(ch, { hit: allHits(ch) }, 3000);
    expect(early.hits).toBe(ch.tiles.filter((x) => x.k === 0 && x.t <= 4500).length);
    expect(early.grade).toBe('F');
    // duplicates and junk don't count twice
    expect(c.judge(ch, { hit: [0, 0, 0, '1', -3, 1e9, 'x', 2.5] }, end).hits).toBe(2);
    // no encore after a C, nor before the song ended
    const half = allHits(ch).slice(0, Math.floor(ch.song_tiles * 0.6));
    expect(c.judge(ch, { hit: half, encore: 50 }, end).encore).toBe(0);
    expect(c.judge(ch, { hit: allHits(ch), encore: 50 }, 1000).encore).toBe(0);
    expect(c.judge(ch, { hit: 'nope', encore: 'x' }, end)).toMatchObject({ hits: 0, encore: 0, grade: 'F' });
  });

  it('a performance is the hit tiles laid on the song beats', () => {
    const s = c.SONG_BY_ID.get('kalin');
    const ch = c.chart(s, 2, 11, 'bass');
    const mask = allHits(ch).map((i) => (i % 2 ? '1' : '0')).join('');
    const notes = c.heard(s, 'bass', 2, 11, mask);
    expect(notes.length).toBe([...mask].filter((x) => x === '1').length);
    expect(notes[0][0]).toBe(ch.tiles[1].b);
    expect(notes[0][2]).toBe(ch.tiles[1].p);
    expect(c.heard(s, 'bass', 2, 11, '')).toEqual([]);
  });

  it('grades by accuracy', () => {
    expect(c.gradeFor(1)).toBe('S');
    expect(c.gradeFor(0.95)).toBe('A');
    expect(c.gradeFor(0.8)).toBe('B');
    expect(c.gradeFor(0.6)).toBe('C');
    expect(c.gradeFor(0.2)).toBe('F');
  });

  it('pays production minutes, tipped by Resources, less when slower, capped per night', () => {
    const base = { perSec: 100, grade: 'A', res: 2, speed: 2, stage: 2, paidSecs: 0 };
    const a = c.reward(base);
    expect(a.secs).toBe(c.GRADE_MIN.A * 60 * c.tip(2));
    expect(a.amount).toBe(Math.round(100 * a.secs));
    expect(c.reward({ ...base, res: 5 }).amount).toBeGreaterThan(a.amount);
    expect(c.reward({ ...base, res: -1 }).amount).toBeLessThan(a.amount);
    expect(c.reward({ ...base, speed: 0 }).amount).toBeLessThan(a.amount);
    expect(c.reward({ ...base, grade: 'F', acc: 0.1 })).toEqual({ secs: 0, amount: 0 });
    expect(c.reward({ ...base, grade: 'F', acc: 0.4 }).amount).toBeGreaterThan(0);
    expect(c.reward({ ...base, repeat: true }).secs).toBeCloseTo(a.secs * c.REPEAT_SHARE);
    expect(c.reward({ ...base, encore: 20 }).secs).toBeCloseTo(a.secs + 20 * c.ENCORE_SECS * c.tip(2));
    expect(c.reward({ ...base, paidSecs: c.NIGHT_CAP_SECS })).toEqual({ secs: 0, amount: 0 });
    expect(c.reward({ ...base, paidSecs: c.NIGHT_CAP_SECS - 10 }).secs).toBe(10);
    expect(c.reward({ ...base, perSec: 0 }).amount).toBeGreaterThan(0);
    expect(c.tip(-1)).toBe(c.tip(1));
    expect(c.tip(0)).toBe(c.tip(1));
    expect(c.tip(2)).toBe(c.tip(3));
    expect(c.tip(4)).toBe(c.tip(5));
  });

  it('the door answers: a treat for every voice, more for a bigger παρέα, nothing shut', () => {
    expect(c.treatSecs('shut', 5, 4)).toBe(0);
    expect(c.treatSecs('encore', 2, 1)).toBeGreaterThan(c.treatSecs('open', 2, 1));
    expect(c.treatSecs('open', 2, 4)).toBeCloseTo(c.treatSecs('open', 2, 1) * (1 + 3 * c.PAREA_BONUS));
    expect(c.treatSecs('open', 5, 1)).toBeGreaterThan(c.treatSecs('open', 0, 1));
    expect(c.autoAnswer(0.95, 7).answer).toBe('encore');
    expect(c.autoAnswer(0.6, 7).answer).toBe('open');
    expect(c.autoAnswer(0.1, 7).answer).toBe('shut');
    expect(c.autoAnswer(0.6, 7)).toEqual(c.autoAnswer(0.6, 7));
    for (const a of c.ANSWERS) expect(c.HOST_LINES[a].length).toBeGreaterThanOrEqual(3);
    expect(c.GOAL_TIERS.every((t, i, all) => i === 0 || t.at > all[i - 1].at)).toBe(true);
  });

  it('reads Resources from a sheet, Destitute as -1', () => {
    expect(c.resourcesOf({ backgrounds: [{ id: 'backgrounds_resources__resources', name: 'Resources', dots: 3 }] })).toBe(3);
    expect(c.resourcesOf(JSON.stringify({ advantages: { merits: [{ name: 'Resources', dots: 2 }, { name: 'Resources', dots: 4 }] } }))).toBe(5);
    expect(c.resourcesOf({ backgrounds: [{ id: 'backgrounds_resources__destitute', name: 'Destitute', dots: 1 }] })).toBe(-1);
    expect(c.resourcesOf({ backgrounds: [{ name: 'Herd', dots: 3 }] })).toBe(0);
    expect(c.resourcesOf(null, true)).toBe(2);
    expect(c.resourcesOf('not json')).toBe(0);
  });

  it('stage follows the tool tier', () => {
    expect(c.stageFor(0)).toBe(0);
    expect(c.stageFor(8)).toBe(4);
    expect(c.stageFor(99)).toBe(4);
  });

  it('every haven has its own song: the same every time, different from door to door, every part', () => {
    const a = c.hostSong('c:12', 'Toreador');
    expect(c.hostSong('c:12', 'Toreador')).toBe(a);
    expect(c.songById('h:c:12', 'Toreador')).toBe(a);
    expect(a.melody.length).toBeGreaterThan(20);
    const tunes = new Set(['c:1', 'c:2', 'c:3', 'n:4', 'n:5', 'c:6'].map((k) => JSON.stringify(c.hostSong(k, 'Brujah').melody)));
    expect(tunes.size).toBe(6);
    for (const part of c.PART_IDS) {
      const ch = c.chart(a, 2, 9, part);
      expect(c.judge(ch, { hit: allHits(ch) }, ch.song_end_ms + 2000).grade).toBe('S');
    }
    const [last] = a.melody.slice(-1);
    expect(last[1]).toBeGreaterThanOrEqual(1);
    expect(c.songById('nope')).toBeNull();
  });

  it('door lines put the name in, never after an article', () => {
    for (const g of ['S', 'A', 'B', 'C', 'F']) {
      for (const clan of ['Nosferatu', 'Gangrel', 'Caitiff', null]) {
        const line = c.doorLine('Ξένια', clan, g);
        expect(line).toContain('Ξένια');
        expect(line).not.toMatch(/(^|\s)(ο|η|τον|την|του|της)\s+Ξένια/);
      }
    }
    expect(typeof c.treatFor(5)).toBe('string');
    expect(c.treatFor(5, c.seeded('treat:1'))).toBe(c.treatFor(5, c.seeded('treat:1')));
  });
});
