// tests/snowGame.test.js — the snow clicker's pure rules.
const g = require('../services/snowGame');

describe('snow game rules', () => {
  it('prices grow 15% per helper owned', () => {
    expect(g.helperPrice('ghoul', 0)).toBe(15);
    expect(g.helperPrice('ghoul', 1)).toBe(18);
    expect(g.helperPrice('ghoul', 10)).toBe(Math.ceil(15 * 1.15 ** 10));
    expect(g.helperPrice('nope', 0)).toBeNull();
  });

  it('helpers and tools are ordered cheapest first', () => {
    for (const list of [g.HELPERS.map((h) => h.base), g.TOOLS.map((t) => t.price), g.TOOLS.map((t) => t.click)]) {
      expect([...list].sort((a, b) => a - b)).toEqual(list);
    }
    expect(g.nextToolPrice(g.TOOLS.length - 1)).toBeNull();
  });

  it('parses helper JSON defensively', () => {
    expect(g.parseHelpers('{"ghoul":3,"x":9,"warrens":-2}')).toMatchObject({ ghoul: 3, warrens: 0, thinblood: 0 });
    expect(g.parseHelpers('garbage').ghoul).toBe(0);
    expect(g.parseHelpers(null).ghoul).toBe(0);
  });

  it('caps offline production and pays frenzy only for the overlap', () => {
    const helpers = g.parseHelpers({ thinblood: 1 }); // 1/s
    const now = 1e12;
    expect(g.produced({ helpers, tick_ms: now - 100e3 }, now)).toEqual({ secs: 100, amount: 100 });
    expect(g.produced({ helpers, tick_ms: now - 48 * 3600e3 }, now).secs).toBe(g.OFFLINE_CAP_SECS);
    expect(g.produced({ helpers, tick_ms: null }, now).amount).toBe(0);
    const f = g.produced({ helpers, tick_ms: now - 100e3, buff: 'frenzy', buff_until_ms: now - 90e3 }, now);
    expect(f.amount).toBe(100 + 10 * 6);
  });

  it('caps clicks by elapsed time', () => {
    expect(g.allowedClicks(1e9, null, 0)).toBe(g.FIRST_CLICK_SECS * g.MAX_CPS);
    expect(g.allowedClicks(5, 0, 10e3)).toBe(5);
    expect(g.allowedClicks(1e9, 0, 1e9)).toBe(g.CLICK_WINDOW_SECS * g.MAX_CPS);
    expect(g.allowedClicks(-3, 0, 1e4)).toBe(0);
    expect(g.allowedClicks('x', 0, 1e4)).toBe(0);
  });

  it('click power: tool, production share and blood rush', () => {
    const s = { tool: 2, helpers: g.parseHelpers({ warrens: 10 }) }; // 80/s, share .01
    expect(g.perClick(s, 0)).toBeCloseTo(5 + 0.8);
    expect(g.perClick({ ...s, buff: 'rush', buff_until_ms: 10 }, 0)).toBeCloseTo((5 + 0.8) * 50);
    expect(g.perClick({ ...s, buff: 'rush', buff_until_ms: 10 }, 20)).toBeCloseTo(5.8);
  });

  it('golden flakes: gift first, then lucky / frenzy / rush', () => {
    const s = { helpers: g.parseHelpers({ thinblood: 1 }) };
    expect(g.rollGolden(s, 0, true)).toEqual({ kind: 'gift', amount: g.STARTER_GIFT });
    expect(g.rollGolden(s, 0, false, () => 0.1)).toEqual({ kind: 'lucky', amount: g.LUCKY_SECS });
    expect(g.rollGolden({ helpers: g.parseHelpers({}) }, 0, false, () => 0.1).amount).toBe(13);
    expect(g.rollGolden(s, 0, false, () => 0.6)).toEqual({ kind: 'frenzy', until: 60e3 });
    expect(g.rollGolden(s, 0, false, () => 0.9)).toEqual({ kind: 'rush', until: 12e3 });
  });

  it('a season runs December to 8 January (Athens time)', () => {
    expect(g.seasonKey(new Date('2026-12-24'))).toBe('2026');
    expect(g.seasonKey(new Date('2027-01-08T21:59:00Z'))).toBe('2026');
    expect(g.seasonKey(new Date('2027-01-08T22:00:00Z'))).toBe('2027');
    expect(g.seasonFinished('2026', Date.parse('2027-01-08T22:00:00Z'))).toBe(true);
    expect(g.seasonFinished('2026', Date.parse('2027-01-08T21:59:00Z'))).toBe(false);
  });

  const base = (o = {}) => ({ balance: 0, total: 0, tool: 0, prestige: 0, upgrades: [], achievements: [], stats: {}, ...o, helpers: g.parseHelpers(o.helpers || {}) });

  it('upgrades double their helper; achievements and Diablerie multiply everything', () => {
    expect(g.perSec(base({ helpers: { thinblood: 1 } }))).toBe(1);
    expect(g.perSec(base({ helpers: { thinblood: 1 }, upgrades: ['thinblood:0', 'thinblood:1'] }))).toBe(4);
    expect(g.perSec(base({ helpers: { thinblood: 1 }, prestige: 10, achievements: ['a', 'b'] }))).toBeCloseTo(1.3 * 1.02);
    expect(g.UPGRADES).toHaveLength(g.HELPERS.length * 7);
    expect(g.prestigeFor(1e10)).toBe(10); // cube root of 1e10 / 1e7
    expect(g.prestigeFor(1e7)).toBe(1);
    expect(g.prestigeFor(8e7)).toBe(2);
  });

  it('stopped helpers produce nothing; the Beast wakes at full Hunger', () => {
    const now = 1e12;
    const s = base({ helpers: { thinblood: 1 }, tick_ms: now - 100e3, halt_until_ms: now - 70e3 });
    expect(g.produced(s, now).amount).toBeCloseTo(70);
    const h = base({ hunger: 4.9, hunger_ms: now });
    expect(g.feedHunger(h, 1, now)).toBe(false);
    expect(g.feedHunger(h, 2, now)).toBe(true);
    expect(g.beastActive(h, now + 1000)).toBe(true);
    expect(g.halted(h, now + 1000)).toBe(true);
    expect(g.perClick(h, now + 1000)).toBe(g.BEAST_CLICK);
    expect(g.hungerNow(base({ hunger: 2, hunger_ms: now }), now + 4000)).toBe(1);
  });

  it('event days pay double for the part of today that is covered', () => {
    const eve = Date.parse('2026-12-24T10:00:00Z'); // 12:00 in Athens
    const s = base({ helpers: { thinblood: 1 }, tick_ms: eve - 3600e3 });
    expect(g.eventDay(eve)).toBe(true);
    expect(g.produced(s, eve).amount).toBeCloseTo(7200);
    expect(g.eventDay(Date.parse('2026-12-23T10:00:00Z'))).toBe(false);
    expect(g.adventToday(eve)).toBe('2026-12-24');
    expect(g.adventToday(Date.parse('2026-12-27T10:00:00Z'))).toBeNull();
  });

  it('red flakes pay or tithe; achievements are earned once', () => {
    const s = base({ helpers: { thinblood: 1 }, balance: 1000 });
    expect(g.rollHunter(s, () => 0.1)).toEqual({ kind: 'win', amount: 3600 });
    expect(g.rollHunter(s, () => 0.9)).toEqual({ kind: 'loss', amount: -100 });
    const a = base({ total: 2e6, helpers: { ghoul: 1 } });
    const noon = Date.parse('2026-12-14T10:00:00Z');
    expect(g.checkAchievements(a, noon)).toEqual(['snow_1k', 'snow_1m']);
    expect(g.checkAchievements(a, noon)).toEqual([]);
  });

  it('Blood Bond perks (12-17 batch) change exactly their own rule', () => {
    const now = 1e12;
    const P = (perks, o = {}) => base({ helpers: { thinblood: 1 }, perks, ...o });
    expect(g.helperPrice('ghoul', 10, P(['helper_cheap']))).toBe(Math.ceil(15 * 1.15 ** 10 * 0.9));
    const u = g.UPGRADE_BY_ID.get('ghoul:0');
    expect(g.upgradePrice(P(['upgrade_cheap']), u)).toBe(u.price / 2);
    expect(g.upgradePrice(P([]), u)).toBe(u.price);
    expect(g.startTool(P(['spade_start', 'shovel_start', 'steak_start']))).toBe(3);
    expect(g.keepShare(P(['keep_helpers']))).toBe(0.05);
    expect(g.keepShare(P(['keep_helpers', 'keep_helpers_2']))).toBe(0.15);
    expect(g.rollGolden(P(['lucky_big']), 0, false, () => 0.1).amount).toBe(25 * 60);
    expect(g.produced(P(['frenzy_10'], { tick_ms: now - 10e3, buff: 'frenzy', buff_until_ms: now + 1 }), now).amount).toBeCloseTo(100);
    expect(g.rollHunter(P(['sheriff_luck']), () => 0.6).kind).toBe('win');
    expect(g.rollHunter(P([]), () => 0.6).kind).toBe('loss');
    const tame = P(['beast_tame'], { hunger: 4.9, hunger_ms: now });
    expect(g.feedHunger(tame, 2, now)).toBe(true);
    expect(g.halted(tame, now + 1000)).toBe(false);
    expect(g.offlineCap(P(['idle_12h', 'idle_24h']))).toBe(24 * 3600);
    expect(g.breachHaltSecs(P(['breach_cover']))).toBe(10);
    // deep_blood: x1.10 per rank, multiplied; each rank costs double the last
    const deep = g.PERK_BY_ID.get('deep_blood');
    expect(g.perkCost(P(['deep_blood', 'deep_blood']), deep)).toBe(4000);
    expect(g.mult(P(['deep_blood', 'deep_blood']))).toBeCloseTo(1.21);
    expect(g.bloodBonus(P(['deep_blood'], { prestige: 1 }))).toBeCloseTo(g.PRESTIGE_BONUS);
    // every needs points at a real perk listed before it
    g.PERKS.forEach((x, i) => { if (x.needs) expect(g.PERKS.findIndex((y) => y.id === x.needs)).toBeLessThan(i); });
  });
});

describe('buying in bulk and the 12-21 perks', () => {
  const P = (perks, o = {}) => ({ balance: 0, total: 0, tool: 0, prestige: 0, upgrades: [], achievements: [], stats: {}, perks, ...o, helpers: g.parseHelpers({ thinblood: 1 }) });
  it('a bulk price is the sum of the single prices, perk discount included', () => {
    expect(g.helperPriceN('ghoul', 3, 1)).toBe(g.helperPrice('ghoul', 3));
    let sum = 0;
    for (let k = 0; k < 10; k++) sum += g.helperPrice('ghoul', 3 + k, P(['helper_cheap']));
    expect(g.helperPriceN('ghoul', 3, 10, P(['helper_cheap']))).toBe(sum);
    expect(g.BUY_COUNTS).toEqual([1, 10, 20, 50, 100]);
  });
  it('each new perk changes exactly its own rule', () => {
    const now = 1e12;
    expect(g.startTool(P(['steak_start', 'blower_start']))).toBe(4);
    expect(g.keepShare(P(['keep_helpers', 'keep_helpers_2', 'keep_helpers_3']))).toBe(0.3);
    expect(g.offlineCap(P(['idle_24h', 'idle_48h']))).toBe(48 * 3600);
    expect(g.hungerPerClick(P(['hunger_calm']))).toBeCloseTo(g.HUNGER_PER_CLICK * 0.7);
    expect(g.hungerPerClick(P([]))).toBe(g.HUNGER_PER_CLICK);
    const calm = P(['hunger_calm'], { hunger: 0, hunger_ms: now });
    g.feedHunger(calm, 100, now);
    expect(calm.hunger).toBeCloseTo(100 * g.HUNGER_PER_CLICK * 0.7);
    const ups = ['ghoul:0', 'ghoul:1', 'ghoul:2', 'kotes:1', 'kotes:5'];
    expect(g.keptUpgrades(P(['keep_upgrades'], { upgrades: ups }))).toEqual(['ghoul:0', 'ghoul:1', 'kotes:1']);
    expect(g.keptUpgrades(P([], { upgrades: ups }))).toEqual([]);
  });
});

describe('live bar names', () => {
  it('the Prince always goes by his surname; everyone else by first name', () => {
    const { first } = require('../services/snowFeed');
    expect(first('Andreas Marnezos')).toBe('Marnezos');
    expect(first('Αντρέας Μαρνέζος')).toBe('Μαρνέζος');
    expect(first('Elena Dimakopoulou')).toBe('Elena');
  });
});

describe('secret badges', () => {
  it('count toward the Diablerie bonus, never the +1% badge bonus', () => {
    const s = { prestige: 2, achievements: ['first_click', 'night_owl', 'santa'] };
    expect(g.secretCount(s)).toBe(2);
    expect(g.bloodBonus(s)).toBeCloseTo(0.12);
    expect(g.mult(s)).toBeCloseTo(1.12 * 1.01);
  });
  it('time-based secrets read Athens time', () => {
    const s = { helpers: g.parseHelpers({}), stats: {}, achievements: [], total: 0, tool: 0, upgrades: [], prestige: 0 };
    const fresh = g.checkAchievements(s, Date.parse('2026-12-25T01:30:00Z')); // 03:30 Athens, Christmas
    expect(fresh).toEqual(expect.arrayContaining(['night_owl', 'xmas_day']));
    expect(g.checkAchievements({ ...s, achievements: [] }, Date.parse('2026-12-31T22:10:00Z'))).toContain('new_year');
    const noon = Date.parse('2026-12-14T10:00:00Z');
    expect(g.checkAchievements({ ...s, achievements: [], total: 2e8, prestige: 1 }, noon)).not.toContain('claws_only'); // after Diablerie
    expect(g.checkAchievements({ ...s, achievements: [], total: 2e6 }, noon)).toContain('claws_only');
  });
});

describe('live events', () => {
  it('a storm doubles only the minutes it overlaps, never the whole time away', () => {
    const s = { helpers: g.parseHelpers({ thinblood: 1 }), upgrades: [], achievements: [], prestige: 0, stats: {}, perks: [] };
    const now = Date.parse('2026-12-14T12:00:00Z');
    s.tick_ms = now - 8 * 3600e3; // 8 h away
    const plain = g.produced({ ...s }, now).amount;
    const live = { id: 'x', kind: 'storm', from_ms: now - 600e3, until_ms: now + 600e3 }; // last 10 minutes
    expect(g.produced({ ...s }, now, live).amount).toBeCloseTo(plain + 600, 3);
    expect(g.produced({ ...s }, now, { ...live, kind: 'goblins' }).amount).toBeCloseTo(plain, 3);
  });
  it('parseLive refuses junk', () => {
    expect(g.parseLive('{"kind":"nuke","from_ms":1,"until_ms":2}')).toBeNull();
    expect(g.parseLive('oops')).toBeNull();
    expect(g.parseLive('{"id":"a","kind":"storm","from_ms":1,"until_ms":2}')).toMatchObject({ kind: 'storm' });
  });
});

describe("the Helpers' strike", () => {
  const base = { helpers: g.parseHelpers({ thinblood: 1 }), upgrades: [], achievements: [], prestige: 0, stats: {}, perks: [] };
  const now = Date.parse('2026-12-19T22:00:00Z'); // midnight Athens, the end of the strike
  const strike = (pay) => ({ id: 's', from_ms: now - 7 * 3600e3, until_ms: now, pay });

  it('pay follows the union tiers', () => {
    expect([0, 0.24, 0.25, 0.5, 0.74, 0.75, 1].map(g.strikePay)).toEqual([0, 0, 0.1, 0.25, 0.25, 0.5, 0.5]);
  });
  it('production is the pay share inside the window only, also for a player away across it', () => {
    const away = { ...base, tick_ms: now - 8 * 3600e3 }; // 1 h before the strike + the 7 h of it
    expect(g.produced({ ...away }, now).amount).toBeCloseTo(8 * 3600, 3);
    expect(g.produced({ ...away }, now, null, strike(0)).amount).toBeCloseTo(3600, 3);
    expect(g.produced({ ...away }, now, null, strike(0.25)).amount).toBeCloseTo(3600 + 0.25 * 7 * 3600, 3);
    expect(g.produced({ ...base, tick_ms: now - 3600e3 }, now + 3600e3, null, strike(0)).amount).toBeCloseTo(3600, 3); // after it ends: full again
  });
  it('the counter shows the pay share, 0 on a full strike', () => {
    expect(g.factorAt(base, now - 1000, null, null, strike(0))).toBe(0);
    expect(g.factorAt(base, now - 1000, null, null, strike(0.1))).toBe(0.1);
    expect(g.factorAt(base, now + 1000, null, null, strike(0))).toBe(1);
  });
  it('refund is the dues plus the union share of them; parseStrike refuses junk', () => {
    expect(g.strikeRefund(1000, 0.5)).toBe(1500);
    expect(g.parseStrike('{"id":"a","open_ms":1,"from_ms":2,"until_ms":3}')).toMatchObject({ id: 'a', close_ms: 3 }); // closes with the strike
    expect(g.parseStrike('{"id":"a","open_ms":1,"from_ms":2,"until_ms":3,"close_ms":9}').close_ms).toBe(9);
    expect(g.parseStrike('{"id":"a","open_ms":1,"from_ms":2,"until_ms":3,"close_ms":2}').close_ms).toBe(3); // never before the strike ends
    expect(g.parseStrike('{"id":"a","open_ms":5,"from_ms":2,"until_ms":3}')).toBeNull();
    expect(g.parseStrike('oops')).toBeNull();
  });
});

describe('Blood Potency repair (12-15 rule change)', () => {
  const save = (o) => ({ prestige: 0, blood: 0, total: 0, stats: {}, ...o });
  it('moves an old level to what its snow is worth now, with the blood, once', () => {
    const s = save({ prestige: 1, blood: 1, total: 3e8 }); // reset at 1e8 under the old rule
    expect(g.repairPotency(s)).toBe(1); // 1e8 now = level 2
    expect(s).toMatchObject({ prestige: 2, blood: 2 });
    expect(g.repairPotency(s)).toBe(0);
    expect(s.prestige).toBe(2);
  });
  it('never more than the total allows, never less than they had', () => {
    const big = save({ prestige: 6, blood: 6, total: 4e8 }); // square-root era: inflated
    expect(g.repairPotency(big)).toBe(0);
    expect(big.prestige).toBe(6);
    const capped = save({ prestige: 2, total: 1e8 }); // worth level 4 (8e8 old), total allows 2
    g.repairPotency(capped);
    expect(capped.prestige).toBe(2);
    const fresh = save({});
    expect(g.repairPotency(fresh)).toBe(0);
    expect(fresh.stats.bp_v).toBeGreaterThan(0);
  });
});

