// tests/snowCarols.test.js — Κάλαντα (the snow game's rhythm game): pure rules.
const c = require('../services/snowCarols');

describe('snow carols rules', () => {
  it('every song parses and builds a chart', () => {
    expect(c.SONGS.length).toBeGreaterThanOrEqual(6);
    for (const s of c.SONGS) {
      expect(s.melody.length).toBeGreaterThan(20);
      for (const [p, beats] of s.melody) { expect(p).toBeGreaterThan(40); expect(beats).toBeGreaterThan(0); }
      const ch = c.chart(s.id, 1, 7);
      expect(ch.song_tiles).toBe(s.melody.length); // no chords at the normal speed
      expect(ch.tiles.every((x) => x.lane >= 0 && x.lane < c.LANES)).toBe(true);
    }
  });

  it('the same seed builds the same chart, another seed other lanes', () => {
    expect(c.chart('jingle', 3, 42)).toEqual(c.chart('jingle', 3, 42));
    expect(c.chart('jingle', 3, 42).tiles.map((x) => x.lane)).not.toEqual(c.chart('jingle', 3, 43).tiles.map((x) => x.lane));
    expect(c.chart('nope', 1, 1)).toBeNull();
    expect(c.chart('jingle', 9, 1)).toBeNull();
  });

  it('faster speeds add chords and shorten the song; encores speed up', () => {
    const slow = c.chart('deck', 1, 5);
    const fast = c.chart('deck', 4, 5);
    expect(fast.song_tiles).toBeGreaterThan(slow.song_tiles);
    expect(fast.song_end_ms).toBeLessThan(slow.song_end_ms);
    const firstOf = (ch, k) => ch.tiles.find((x) => x.k === k);
    const loopLen = (k) => firstOf(slow, k + 1).t - firstOf(slow, k).t;
    expect(loopLen(3)).toBeLessThan(loopLen(1));
  });

  it('judges a report by the server clock', () => {
    const ch = c.chart('jingle', 1, 9);
    const end = ch.song_end_ms + 2000;
    const full = c.judge(ch, { hits: 1e6, encore: 1e6 }, end);
    expect(full.hits).toBe(ch.song_tiles);
    expect(full.grade).toBe('S');
    expect(full.perfect).toBe(true);
    // encore tiles only up to what had reached the line
    expect(full.encore).toBe(ch.tiles.filter((x) => x.k > 0 && x.t <= end + 1500).length);
    // three seconds in: only the first few tiles can have been hit
    const early = c.judge(ch, { hits: 1e6 }, 3000);
    expect(early.hits).toBe(ch.tiles.filter((x) => x.k === 0 && x.t <= 4500).length);
    expect(early.grade).toBe('F');
    // no encore after a C, nor before the song ended
    const half = Math.floor(ch.song_tiles * 0.6);
    expect(c.judge(ch, { hits: half, encore: 50 }, end).encore).toBe(0);
    expect(c.judge(ch, { hits: ch.song_tiles, encore: 50 }, 1000).encore).toBe(0);
    // junk is zero, never negative
    expect(c.judge(ch, { hits: -5, encore: 'x' }, end)).toMatchObject({ hits: 0, encore: 0, grade: 'F' });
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
    expect(c.reward({ ...base, grade: 'F', acc: 0.1 })).toEqual({ secs: 0, amount: 0 }); // a miss-everything F pays nothing
    expect(c.reward({ ...base, grade: 'F', acc: 0.4 }).amount).toBeGreaterThan(0);        // trying pays a crumb
    expect(c.reward({ ...base, repeat: true }).secs).toBeCloseTo(a.secs * c.REPEAT_SHARE);  // again at the same door
    expect(c.reward({ ...base, encore: 20 }).secs).toBeCloseTo(a.secs + 20 * c.ENCORE_SECS * c.tip(2));
    expect(c.reward({ ...base, paidSecs: c.NIGHT_CAP_SECS })).toEqual({ secs: 0, amount: 0 });
    expect(c.reward({ ...base, paidSecs: c.NIGHT_CAP_SECS - 10 }).secs).toBe(10);
    expect(c.reward({ ...base, perSec: 0 }).amount).toBeGreaterThan(0); // no helpers yet: a small treat anyway
    // the pay reveals only the band, never the dots or a Destitute flaw
    expect(c.tip(-1)).toBe(c.tip(1));
    expect(c.tip(0)).toBe(c.tip(1));
    expect(c.tip(2)).toBe(c.tip(3));
    expect(c.tip(4)).toBe(c.tip(5));
  });

  it('reads Resources from a sheet, Destitute as -1', () => {
    expect(c.resourcesOf({ backgrounds: [{ id: 'backgrounds_resources__resources', name: 'Resources', dots: 3 }] })).toBe(3);
    expect(c.resourcesOf(JSON.stringify({ advantages: { merits: [{ name: 'Resources', dots: 2 }, { name: 'Resources', dots: 4 }] } }))).toBe(5);
    expect(c.resourcesOf({ backgrounds: [{ id: 'backgrounds_resources__destitute', name: 'Destitute', dots: 1 }] })).toBe(-1);
    expect(c.resourcesOf({ backgrounds: [{ name: 'Herd', dots: 3 }] })).toBe(0);
    expect(c.resourcesOf(null, true)).toBe(2);
    expect(c.resourcesOf('not json')).toBe(0);
  });

  it('stage follows the tool tier; the host suggests a song per night', () => {
    expect(c.stageFor(0)).toBe(0);
    expect(c.stageFor(8)).toBe(4);
    expect(c.stageFor(99)).toBe(4);
    expect(c.SONG_BY_ID.has(c.songFor('c:12', '2026-12-24'))).toBe(true);
    expect(c.songFor('c:12', '2026-12-24')).toBe(c.songFor('c:12', '2026-12-24'));
  });

  it('every haven has its own song: the same every time, different from door to door', () => {
    const a = c.hostSong('c:12', 'Toreador');
    expect(c.hostSong('c:12', 'Toreador')).toBe(a);
    expect(c.songById('h:c:12', 'Toreador')).toBe(a);
    expect(a.melody.length).toBeGreaterThan(20);
    const tunes = new Set(['c:1', 'c:2', 'c:3', 'n:4', 'n:5', 'c:6'].map((k) => JSON.stringify(c.hostSong(k, 'Brujah').melody)));
    expect(tunes.size).toBe(6);
    const ch = c.chart(a, 2, 9);
    expect(ch.song_tiles).toBeGreaterThanOrEqual(a.melody.length);
    expect(c.judge(ch, { hits: 1e6 }, ch.song_end_ms + 2000).grade).toBe('S');
    // the song ends home: the tonic, held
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
  });
});
