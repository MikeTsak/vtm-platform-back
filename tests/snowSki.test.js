// Κατάβαση στην Πάρνηθα, the rules: what a reported run is worth believing, and what it pays.
const ski = require('../services/snowSki');
const g = require('../services/snowGame');
const { parseDays } = require('../services/snowCasino');

const END = 120e3;
const perfect = { m: 2100, gates: 4 };

describe('snowSki', () => {
  it('opens by itself on 1 January, Athens time, and closes at its end', () => {
    const open = (iso) => parseDays(ski.DEFAULT_DAYS).includes(g.athens(Date.parse(iso)).date);
    expect(open('2026-12-31T23:59:59+02:00')).toBe(false);
    expect(open('2027-01-01T00:00:00+02:00')).toBe(true);
    expect(open('2027-01-01T23:59:59+02:00')).toBe(true);
    expect(open('2027-01-02T00:00:00+02:00')).toBe(false);
  });

  it('believes only what the time allows', () => {
    expect(ski.judge(perfect, END)).toEqual({ m: 2100, gates: 4, allGates: true, beat: true, score: 0, rodia: 0, combo: 0 });
    expect(ski.judge({ ...perfect, score: 20000, rodia: 300, combo: 150 }, END)).toMatchObject({ score: 20000, rodia: 300, combo: 150 });
    for (const bad of [{ score: 1e6 }, { score: -1 }, { score: 1.5 }, { score: 'x' }, { rodia: 5000 }, { combo: 9999 }]) expect(ski.judge({ ...perfect, ...bad }, END)).toBeNull();
    expect(ski.judge({ m: 400, gates: 0 }, 10e3)).toBeNull(); // too far for 10 s
    expect(ski.judge({ m: 150, gates: 0 }, 10e3)).toMatchObject({ m: 150, beat: false });
    expect(ski.judge({ m: 499, gates: 2 }, END)).toBeNull(); // the second digit waits at 500 m
    expect(ski.judge({ m: 500, gates: 2 }, END)).toMatchObject({ allGates: false });
    expect(ski.judge(perfect, ski.RUN_MAX_MS + 1)).toBeNull();
    for (const bad of [undefined, {}, { m: 'x', gates: 0 }, { m: -1, gates: 0 }, { m: 10, gates: 5 }, { m: 10, gates: 0.5 }]) expect(ski.judge(bad, END)).toBeNull();
    // nobody covers more ground per second than the fastest skier on a golden ρόδι
    for (let s = 0; s < 400; s += 7) expect(ski.farthest(s + 1) - ski.farthest(s)).toBeLessThanOrEqual(ski.SPEED.top + ski.SPEED.gold + 1e-9);
  });

  it('beating him means skiing on past the place where he stops', () => {
    expect(ski.judge({ m: ski.STOP, gates: 0 }, END).beat).toBe(false);
    expect(ski.judge({ m: ski.STOP + 1, gates: 0 }, END).beat).toBe(true);
  });

  it('pays minutes of production, capped, with a floor for players without helpers', () => {
    const j = ski.judge(perfect, END);
    expect(ski.reward(j, 10)).toEqual({ minutes: 50, amount: 50 * 60 * 10 });
    expect(ski.reward({ ...j, m: 9000 }, 10).minutes).toBe(50); // further pays no more
    expect(ski.reward({ m: ski.STOP / 2, allGates: false, beat: false }, 10).minutes).toBe(15);
    expect(ski.reward(j, 0).amount).toBe(250);
    expect(ski.reward({ m: 0, allGates: false, beat: false }, 10).amount).toBe(0);
  });

  it('the podium is due once, after the last run of the last day can have ended', () => {
    const due = (iso, paid = '', days = ['2027-01-01']) => ski.podiumDay(days, paid, Date.parse(iso), (t) => g.athens(t).date);
    expect(due('2027-01-01T23:59:00+02:00')).toBeNull();
    expect(due('2027-01-02T00:15:00+02:00')).toBeNull();
    expect(due('2027-01-02T00:30:00+02:00')).toBe('2027-01-01');
    expect(due('2027-01-02T00:30:00+02:00', '2027-01-01')).toBeNull();
    expect(due('2027-01-02T00:30:00+02:00', '', ['2027-01-01', '2027-01-02'])).toBeNull();
    expect(due('2027-01-03T00:30:00+02:00', '', ['2027-01-01', '2027-01-02'])).toBe('2027-01-02');
    expect(due('2027-01-09T12:00:00+02:00')).toBeNull(); // too late to start paying for it
  });

  it('the mountain changes with the day, not with the player', () => {
    expect(ski.seedFor('2027-01-01')).toBe(ski.seedFor('2027-01-01'));
    expect(ski.seedFor('2027-01-01')).not.toBe(ski.seedFor('2027-01-02'));
  });
});
