// tests/snowElysium.test.js — the Haven's pure rules (the shelter: rooms, merits, supplies, residents).
const e = require('../services/snowElysium');

const H = 3600e3;
const S = 1e6;
const RICH = 1e30;
const WING = Object.fromEntries(e.WINGS.map((w, i) => [w.id, i]));
// the rules below are tested on the old four-room start (dorm, power, water, taverna); a real new
// house starts with a dorm and the hatch (tested on its own)
const fresh = (seed = 't') => {
  const a = e.emptyHouse(S, 0, seed);
  a.rooms = [['dorm', 0, 0], ['power', 0, 1], ['water', 0, 2], ['food', 1, 0]].map(([type, f, x], i) => ({ id: `r${i + 1}`, type, f, x, w: 1, lvl: 1, stock: 0, rush: [], inc: null }));
  a.next = 5;
  return a;
};
const roomOfType = (a, type) => a.rooms.find((r) => r.type === type);

// A house where `ids` all work in one room of `type` (the doors' rules skipped: this tests the crew).
function staffed(type, ids, more = {}) {
  const a = fresh();
  a.unlocked = Object.keys(e.TYPES);
  a.rooms.push({ id: 'rx', type, f: 2, x: 0, w: 3, lvl: 1, stock: 0, rush: [], inc: null });
  for (const id of ids) a.who[id] = { r: 'rx', at: 0 };
  for (const [rid, list] of Object.entries(more)) for (const id of list) a.who[id] = { r: rid, at: 0 };
  return a;
}
const crew = (type, ids, at) => e.crew(staffed(type, ids), at).get('rx');
const work = (type, ids, at) => crew(type, ids, at).work;
// the work before mood (mood is its own multiplier, tested on its own): for the ability maths
const bare = (type, ids, at) => crew(type, ids, at).each.reduce((s, o) => s + o.work / (0.85 + 0.3 * (o.happy / 100)), 0);
const why = (type, ids, at) => crew(type, ids, at).still.map((s) => `${s.id}:${s.why}`).sort();

describe('Ηλύσιο data', () => {
  it('every pair rule names creatures or tags that exist, and every creature is sane', () => {
    const tags = new Set(e.CREATURES.flatMap((c) => c.tags || []));
    for (const r of [...e.HARD, ...e.SOFT, ...e.FRIEND]) {
      for (const x of [r.a, r.b]) expect(x[0] === '#' ? tags.has(x.slice(1)) : e.BY_ID.has(x)).toBe(true);
      expect(r.why.length).toBeGreaterThan(10);
    }
    for (const c of e.CREATURES) {
      expect(c.fee).toBeGreaterThan(0);
      expect(c.work).toBeGreaterThan(0);
      for (const w of [c.likes, ...(c.only || [])].filter(Boolean)) expect(WING[w]).toBeDefined();
      if (c.only && c.likes) expect(c.only).toContain(c.likes);
    }
    expect(new Set(e.CREATURES.map((c) => c.id)).size).toBe(e.CREATURES.length);
    expect(JSON.stringify(e.catalog())).not.toMatch(/1937/);
  });
  it('every creature: Physical, Social, Mental at 1-5 dots, one special ability, a tier, somewhere to work', () => {
    const cat = e.catalog();
    const ABIL = ['alone', 'pigs', 'eats', 'needs', 'near', 'night', 'mimic', 'golden', 'pair', 'kin', 'wingWork', 'humble', 'leech',
      'stir', 'fated', 'partyChaos', 'hush', 'wingChaos', 'thrift', 'brave', 'frugal', 'quick'];
    for (const c of cat.creatures) {
      expect(Object.keys(c.dots).sort()).toEqual(['men', 'phys', 'soc']);
      for (const v of Object.values(c.dots)) expect(Number.isInteger(v) && v >= 1 && v <= 5, c.id).toBe(true);
      expect(ABIL.some((k) => c[k] != null), c.id).toBe(true);
      expect(c.say.length, c.id).toBeGreaterThan(0);
      expect(e.RANKS).toContain(c.rank);
      expect(c.rooms.length, c.id).toBeGreaterThan(0);
    }
    const n = (r) => cat.creatures.filter((c) => c.rank === r).length;
    expect(n('S')).toBeGreaterThan(5);
    expect(n('S')).toBeLessThan(n('B'));
    expect(cat.creatures.find((c) => c.id === 'athena').dots.men).toBe(5);
    // the dots fit who they are: Scrooge counts, he does not lift; Ares is war
    expect(cat.creatures.find((c) => c.id === 'scrooge').dots).toEqual({ phys: 1, soc: 1, men: 4 });
    expect(cat.creatures.find((c) => c.id === 'ares').dots.phys).toBe(5);
    // the room each one loves wants one of its best attributes (at most a dot below its top)
    for (const c of cat.creatures.filter((o) => o.likes)) {
      const top = Math.max(...Object.values(c.dots));
      expect(c.dots[cat.types[c.likes].stat], c.id).toBeGreaterThanOrEqual(top - 1);
    }
    expect(cat.creatures.find((c) => c.id === 'vrykolakas').rooms).not.toContain('water'); // no outdoor work for the night folk
    expect(cat.creatures.find((c) => c.id === 'helios').rooms).toEqual(expect.arrayContaining(['machine']));
    expect(cat.creatures.find((c) => c.id === 'helios').rooms).toContain('cell'); // anyone can be locked up
  });
  it('the tier sets the price: S dearest, D cheapest, the union and the gate cheaper', () => {
    const a = fresh();
    const of = (r) => e.CREATURES.find((c) => e.RANK.get(c.id) === r).id;
    expect(e.feeOf(a, of('S'), false)).toBeGreaterThan(e.feeOf(a, of('A'), false));
    expect(e.feeOf(a, of('C'), false)).toBeGreaterThan(e.feeOf(a, of('D'), false));
    expect(e.feeOf(a, of('D'), false)).toBe(Math.ceil(e.PRICE_K * S * 9 / 1000));
    expect(e.feeOf(a, of('S'), true)).toBeLessThan(e.feeOf(a, of('S'), false));
    expect(e.feeOf(a, of('S'), false, true)).toBeLessThan(e.feeOf(a, of('S'), false));
  });
});

describe('the cast and its meta', () => {
  it('over a hundred residents, no pair both friends and at war, every one with art baked', () => {
    expect(e.CREATURES.length).toBeGreaterThanOrEqual(100);
    for (const c of e.CREATURES) for (const d of e.CREATURES) {
      if (c.id < d.id) expect(!!(e.rulesOf(e.FRIEND, c, d) && (e.rulesOf(e.SOFT, c, d) || e.rulesOf(e.HARD, c, d)))).toBe(false);
    }
    for (const c of e.CREATURES) {
      if (c.needs) expect(c.needs[0] === '#' ? e.CREATURES.some((o) => o.id !== c.id && e.matches(c.needs, o)) : e.BY_ID.has(c.needs)).toBe(true);
      expect(['greek', 'vampire', 'beast', 'xmas', 'folk']).toContain(c.kind);
    }
    const man = JSON.parse(require('fs').readFileSync(require('path').join(__dirname, '../../front/public/voxels/manifest.json'), 'utf8'));
    for (const c of e.CREATURES) expect(man.creatures[c.id], c.id).toBeDefined();
  });
});

describe('the abilities (one field each, read by crew)', () => {
  it('every target an ability names exists, and every ability has its sentence', () => {
    const exists = (x) => (x[0] === '#' ? e.CREATURES.some((o) => e.matches(x, o)) : e.BY_ID.has(x));
    for (const c of e.CREATURES) {
      for (const x of [c.needs, c.near, c.hush, c.kin?.tag, c.leech?.of, c.pair?.with, ...(c.immune || [])].filter(Boolean)) expect(exists(x), `${c.id} -> ${x}`).toBe(true);
      if (c.pair) expect(e.BY_ID.get(c.pair.with).pair.with).toBe(c.id);
      for (const s of e.sayOf(c)) expect(typeof s.text === 'string' && s.text.length > 5, c.id).toBe(true);
    }
  });
  it('alone: whoever shares Medusa\'s room turns to stone, unless immune', () => {
    expect(why('fuel', ['medusa', 'elf', 'santa'])).toEqual(['elf:stone', 'santa:stone']);
    expect(work('fuel', ['medusa', 'elf', 'santa'])).toBeCloseTo(work('fuel', ['medusa']), 9);
    expect(why('fuel', ['medusa', 'gorgons', 'elf'])).toEqual(['elf:stone']);
    expect(why('water', ['siren', 'odysseus'])).toEqual([]);
  });
  it('needs, pigs, eats: Echo beside Narcissus, Circe\'s pigs, Kronos swallows the weakest', () => {
    expect(work('food', ['echo'])).toBe(0);
    expect(work('food', ['echo', 'narcissus'])).toBeGreaterThan(work('food', ['narcissus']));
    expect(why('blood', ['thinblood'])).toEqual(['thinblood:needs']);
    expect(why('blood', ['thinblood', 'ventrue'])).toEqual([]);
    expect(why('magic', ['circe', 'brujah'])).toEqual(['brujah:pig']);
    expect(crew('food', ['circe', 'brujah']).chaos).toBeCloseTo(crew('food', ['circe']).chaos, 9);
    expect(why('fuel', ['kronos', 'elf', 'santa'])).toEqual(['elf:eaten']);
    expect(why('machine', ['kronos', 'sisyphus'])).toEqual([]); // bound: too heavy to swallow
  });
  it('near: Scylla and Charybdis work only in rooms that touch', () => {
    const a = staffed('water', ['scylla']);
    a.rooms.push({ id: 'ry', type: 'water', f: 2, x: 2, w: 1, lvl: 1, stock: 0, rush: [], inc: null });
    a.rooms.find((r) => r.id === 'rx').w = 2;
    a.who.charybdis = { r: 'ry', at: 0 };
    expect(e.crew(a).get('rx').still).toEqual([]);
    a.rooms.find((r) => r.id === 'ry').f = 5; // far away now
    expect(e.crew(a).get('rx').still.map((s) => s.why)).toEqual(['near']);
  });
  it('night: Mora sleeps until the party, then works without the union\'s cut', () => {
    expect(work('magic', ['mora'])).toBe(0);
    expect(work('magic', ['mora'], { party: true, pay: 0 })).toBeGreaterThan(0);
    expect(work('food', ['athena'], { party: true, pay: 0 })).toBe(0);
  });
  it('golden, mimic, humble, leech, stir, fated, hush, kin', () => {
    expect(bare('food', ['midas', 'athena']) - bare('food', ['midas'])).toBeCloseTo(2 * bare('food', ['athena']), 6);
    const a = staffed('food', ['midas', 'athena']);
    expect(e.assign(a, 'athena', null).error).toMatch(/Μίδας/);
    expect(e.evict(a, 'athena').error).toMatch(/Μίδας/);
    expect(e.evict(a, 'midas').ok).toBe(true);
    expect(e.assign(a, 'athena', null).ok).toBe(true);
    expect(bare('fuel', ['aswang', 'zeus'])).toBeCloseTo(2 * bare('fuel', ['zeus']), 6); // copies Zeus
    expect(work('magic', ['nemesis', 'zeus'])).toBeLessThan(work('magic', ['nemesis']) + work('magic', ['zeus']));
    expect(work('magic', ['strigoi', 'zeus'])).toBeGreaterThan(work('magic', ['strigoi']) + work('magic', ['zeus']));
    expect(bare('magic', ['chupacabra', 'zeus'])).toBeCloseTo(bare('magic', ['chupacabra']) + bare('magic', ['zeus']), 6); // beasts only
    expect(crew('food', ['eris', 'ares', 'athena']).chaos).toBeGreaterThan(crew('food', ['ares', 'athena']).chaos + crew('food', ['eris']).chaos);
    expect(crew('food', ['moirai', 'ares', 'athena']).beefs).toEqual([]);
    expect(crew('fuel', ['baboulas', 'kallikantzaros']).chaos).toBeCloseTo(crew('fuel', ['baboulas']).chaos, 9);
    const kin = staffed('blood', ['ventrue'], {});
    kin.rooms.push({ id: 'rk', type: 'fuel', f: 3, x: 0, w: 1, lvl: 1, stock: 0, rush: [], inc: null });
    kin.who.lilith = { r: 'rk', at: 0 };
    expect(e.crew(kin).get('rx').work).toBeGreaterThan(work('blood', ['ventrue']));
  });
  it('the Blue Rose: together they work more, and their room costs twice as much to upgrade', () => {
    expect(bare('food', ['evander', 'halanor'])).toBeCloseTo(1.8 * (bare('food', ['evander']) + bare('food', ['halanor'])), 6);
    const rose = staffed('food', ['evander', 'halanor']);
    const plain = staffed('food', ['elf']);
    const r = (a) => a.rooms.find((x) => x.id === 'rx');
    expect(e.upgradeCost(rose, r(rose))).toBe(2 * e.upgradeCost(plain, r(plain)));
    const scrooge = staffed('food', ['scrooge']);
    expect(e.upgradeCost(scrooge, r(scrooge))).toBe(Math.ceil(e.upgradeCost(plain, r(plain)) / 2));
  });
  it('friends work more, a liked room pays more, a beef raises the incident risk', () => {
    expect(work('food', ['santa', 'elf'])).toBeGreaterThan(work('food', ['santa']) + work('food', ['elf']));
    expect(crew('power', ['santa', 'cyclops']).beefs).toHaveLength(1);
    expect(crew('power', ['santa', 'cyclops']).chaos).toBeGreaterThan(crew('power', ['santa']).chaos + crew('power', ['cyclops']).chaos);
    // the Cyclops likes the forge, which is the power station now
    const sk = e.skill(fresh(), 'cyclops', 'phys');
    expect(bare('power', ['cyclops'])).toBeCloseTo((sk / 3) * 1.5, 6);
    expect(work('power', ['cyclops'])).toBeGreaterThan(bare('power', ['cyclops'])); // and it is happy there
  });
});

describe('building the house', () => {
  it('a new house is small: a dorm and the hatch, four beds; S is 5% of the balance, never under the floor', () => {
    const a = e.emptyHouse(S, 0, 'n');
    expect(a.rooms.map((r) => r.type)).toEqual(['dorm', 'hatch']);
    expect(e.beds(a)).toBe(4);
    expect(e.pop(a)).toBe(0);
    expect(e.foundS(1e8)).toBe(5e6);
    expect(e.foundS(10)).toBe(e.MIN_S);
  });
  it('the hatch makes snow from the first hour, with no power and no fuel, and holds a night of it', () => {
    const a = e.emptyHouse(S, 0, 'h');
    a.res.power = 0;
    a.who.cyclops = { r: a.rooms[1].id, at: 0 };
    e.settle(a, 1 * H);
    const hatch = a.rooms[1];
    expect(hatch.stock).toBeGreaterThan(0);
    e.settle(a, 12 * H);
    const cap = e.capOf(hatch, e.crew(a).get(hatch.id));
    expect(cap).toBeCloseTo(e.rateOf(hatch, e.crew(a).get(hatch.id)) * e.STOCK_SNOW_H, 6);
    expect(hatch.stock).toBeCloseTo(cap, 6); // eight hours' worth waits for the player
  });
  it('a room type opens with BOTH the population and the snow; then each room is bought', () => {
    const a = fresh();
    expect(e.build(a, 'fuel', 1, 1, RICH, 0).error).toMatch(/ξεκλειδώσει/);
    expect(e.unlock(a, 'fuel', RICH).error).toMatch(/ένοικους/);
    for (const id of ['elf', 'santa', 'snowman', 'nymph']) a.who[id] = { r: null, at: 0 };
    a.rooms.push({ id: 'rb', type: 'dorm', f: 1, x: 2, w: 1, lvl: 1, stock: 0, rush: [], inc: null });
    a.who.satyr = { r: null, at: 0 };
    expect(e.pop(a)).toBe(5);
    expect(e.unlock(a, 'fuel', 1).error).toMatch(/χιόνι/);
    const u = e.unlock(a, 'fuel', RICH);
    expect(u.ok).toBe(true);
    expect(u.cost).toBe(Math.ceil(e.PRICE_K * S * e.TYPES.fuel.unlock / 1000));
    expect(e.unlock(a, 'fuel', RICH).error).toMatch(/ήδη/);
    const b1 = e.build(a, 'fuel', 1, 1, RICH, 0);
    expect(b1.ok).toBe(true);
    expect(e.buildCost(a, 'fuel')).toBeGreaterThan(b1.cost); // the second one costs more
  });
  it('builds only on a free slot, under a floor that stands, inside the grid', () => {
    const a = fresh();
    expect(e.build(a, 'power', 0, 0, RICH, 0).error).toMatch(/πιασμένη/);
    expect(e.build(a, 'power', 3, 0, RICH, 0).error).toMatch(/από πάνω/);
    expect(e.build(a, 'power', 0, 3, RICH, 0).error).toBeTruthy();
    expect(e.build(a, 'power', -1, 0, RICH, 0).error).toBeTruthy();
    expect(e.build(a, 'power', 1.5, 0, RICH, 0).error).toBeTruthy();
    expect(e.build(a, 'nope', 1, 1, RICH, 0).error).toBeTruthy();
    expect(e.build(a, 'power', 1, 1, RICH, 0).ok).toBe(true);
    expect(e.build(a, 'power', 2, 0, RICH, 0).ok).toBe(true);
  });
  it('upgrades to level 3, merges twins side by side up to three wide, keeps the crew', () => {
    const a = fresh();
    const pw = roomOfType(a, 'power');
    expect(e.upgrade(a, pw.id, 1, 0).error).toMatch(/χιόνι/);
    expect(e.upgrade(a, pw.id, RICH, 0).ok).toBe(true);
    expect(e.upgrade(a, pw.id, RICH, 0).ok).toBe(true);
    expect(e.upgrade(a, pw.id, RICH, 0).error).toMatch(/τελευταίο/);
    const b = fresh();
    const w0 = roomOfType(b, 'water'); // floor 0, x 2
    const r2 = e.build(b, 'water', 1, 1, RICH, 0).room;
    expect(e.merge(b, r2, 0).error).toBeTruthy(); // the other water is not on the same floor
    expect(e.upgrade(b, r2, RICH, 0).room).toBe(r2);
    const r3 = e.build(b, 'water', 1, 2, RICH, 0).room;
    expect(r3).not.toBe(r2); // level 1 beside level 2: they stay apart
    b.who.nymph = { r: r3, at: 0 };
    expect(e.upgrade(b, r3, RICH, 0).room).toBe(r2); // now twins: they join, the left one carries on
    expect(b.rooms.find((r) => r.id === r2)).toMatchObject({ f: 1, x: 1, w: 2, lvl: 2 });
    expect(b.who.nymph.r).toBe(r2);
    expect(b.rooms.some((r) => r.id === r3)).toBe(false);
    expect(w0.w).toBe(1);
    expect(e.merge(b, r2, 0).error).toBeTruthy(); // nothing left beside it
  });
  it('twins built side by side join on their own, up to three wide', () => {
    const c = fresh();
    const p1 = e.build(c, 'power', 1, 1, RICH, 0).room;
    expect(e.build(c, 'power', 1, 2, RICH, 0).room).toBe(p1);
    expect(c.rooms.find((r) => r.id === p1)).toMatchObject({ x: 1, w: 2 });
    const q = e.build(c, 'power', 2, 0, RICH, 0).room;
    expect(e.build(c, 'power', 2, 1, RICH, 0).room).toBe(q);
    expect(e.build(c, 'power', 2, 2, RICH, 0).room).toBe(q);
    expect(c.rooms.find((r) => r.id === q).w).toBe(3);
  });
  it('every room is reached from the lift: no gaps on a floor', () => {
    const a = fresh();
    expect(e.build(a, 'power', 2, 1, RICH, 0).error).toMatch(/ασανσέρ/);
    expect(e.build(a, 'power', 1, 2, RICH, 0).error).toMatch(/ασανσέρ/);
    const mid = e.build(a, 'dorm', 1, 1, RICH, 0).room;
    e.build(a, 'power', 1, 2, RICH, 0);
    expect(e.demolish(a, mid).error).toMatch(/πιο μέσα/);
  });
  it('demolishes only an empty room that holds nothing up', () => {
    const a = fresh();
    const food = roomOfType(a, 'food');
    a.who.elf = { r: food.id, at: 0 };
    expect(e.demolish(a, food.id).error).toMatch(/Βγάλε/);
    a.who.elf.r = null;
    expect(e.demolish(a, roomOfType(a, 'power').id).error).toMatch(/πιο μέσα/); // water sits past it
    expect(e.demolish(a, roomOfType(a, 'water').id).ok).toBe(true);
    expect(e.demolish(a, roomOfType(a, 'dorm').id).error).toMatch(/κρεβάτι/);
  });
});

describe('residents', () => {
  it('a vampire and a werewolf never share the house; a sun god keeps vampires out', () => {
    const a = fresh();
    expect(e.admit(a, 'vrykolakas', RICH, false, 0).ok).toBe(true);
    const r = e.admit(a, 'werewolf', RICH, false, 0);
    expect(r.error).toMatch(/Βρυκόλακας/);
    expect(r.blocker).toBe('vrykolakas');
    const b = fresh();
    expect(e.admit(b, 'apollo', RICH, false, 0).ok).toBe(true);
    expect(e.admit(b, 'ventrue', RICH, false, 0).error).toMatch(/Απόλλωνας/);
  });
  it('beds limit the house; the Manananggal takes two; the same creature twice is refused', () => {
    const a = fresh();
    for (const id of ['elf', 'santa', 'snowman']) expect(e.admit(a, id, RICH, false, 0).ok).toBe(true);
    expect(e.admit(a, 'elf', RICH, false, 0).error).toMatch(/ήδη/);
    expect(e.admit(a, 'manananggal', RICH, false, 0).error).toMatch(/2 κρεβάτια/);
    expect(e.admit(a, 'nymph', RICH, false, 0).ok).toBe(true);
    expect(e.admit(a, 'satyr', RICH, false, 0).error).toMatch(/κρεβάτι/);
    expect(e.admit(fresh(), 'athena', 1, false, 0).error).toMatch(/χιόνι/);
  });
  it('a newcomer starts at the free seat it is best at', () => {
    const a = fresh();
    e.admit(a, 'cyclops', RICH, false, 0); // strong, and likes the forge: the power station
    expect(a.rooms.find((r) => r.id === a.who.cyclops.r).type).toBe('power');
    e.admit(a, 'nymph', RICH, false, 0);
    expect(a.who.nymph.r).toBeTruthy();
  });
  it('moves: only into rooms it may work in, two to a slot, the bound stay put, the dorm is rest', () => {
    const a = fresh();
    const water = roomOfType(a, 'water');
    e.admit(a, 'vrykolakas', RICH, false, 0);
    expect(e.assign(a, 'vrykolakas', water.id).error).toMatch(/δεν μπαίνει/);
    e.admit(a, 'elf', RICH, false, 0); e.admit(a, 'santa', RICH, false, 0);
    e.assign(a, 'elf', water.id); e.assign(a, 'santa', water.id);
    e.admit(a, 'snowman', RICH, false, 0);
    expect(e.assign(a, 'snowman', water.id).error).toMatch(/χωράει/);
    expect(e.assign(a, 'snowman', roomOfType(a, 'dorm').id).ok || a.who.snowman.r === null).toBe(true);
    expect(e.assign(a, 'elf', 'r999').error).toBeTruthy();
    const b = fresh();
    e.admit(b, 'minotaur', RICH, false, 0);
    expect(b.who.minotaur.r).toBeTruthy();
    expect(e.assign(b, 'minotaur', null).error).toMatch(/κουνιέται/);
    expect(e.evict(b, 'minotaur').error).toMatch(/φεύγει/);
  });
});

describe('the house running', () => {
  const run = (a, hours, strike) => e.settle(a, hours * H, strike);
  it('rooms fill up to what they hold, then wait for a tap; snow goes to the caller, supplies to the store', () => {
    const a = fresh();
    a.unlocked.push('fuel', 'machine');
    const m = a.rooms[a.rooms.push({ id: 'rm', type: 'machine', f: 1, x: 1, w: 1, lvl: 1, stock: 0, rush: [], inc: null }) - 1];
    a.who.athena = { r: 'rm', at: 0 };
    a.who.cyclops = { r: roomOfType(a, 'power').id, at: 0 };
    a.res.fuel = 50; a.res.power = 50; a.res.water = 50; a.res.food = 50;
    run(a, 10);
    const cap = e.capOf(m, e.crew(a).get('rm'));
    expect(m.stock).toBeCloseTo(cap, 6); // full, not more
    const c = e.collect(a, 'rm', 10 * H);
    expect(c.snow).toBeCloseTo((cap * S) / 1000, 3);
    expect(m.stock).toBe(0);
    expect(e.collect(a, 'rm', 10 * H).error).toBeTruthy();
    const pw = roomOfType(a, 'power');
    const before = a.res.power;
    expect(e.collect(a, pw.id, 10 * H).ok).toBe(true);
    expect(a.res.power).toBeGreaterThan(before);
    expect(a.res.power).toBeLessThanOrEqual(e.storeCap(a));
  });
  it('without power nothing works; without fuel the machine stops', () => {
    const a = fresh();
    const water = roomOfType(a, 'water');
    a.who.nymph = { r: water.id, at: 0 };
    a.res.power = 0;
    run(a, 1);
    expect(water.stock).toBe(0);
    const b = fresh();
    b.rooms.push({ id: 'rm', type: 'machine', f: 1, x: 1, w: 1, lvl: 1, stock: 0, rush: [], inc: null });
    b.who.athena = { r: 'rm', at: 0 };
    b.res.power = 100; b.res.fuel = 0;
    run(b, 1);
    expect(b.rooms.find((r) => r.id === 'rm').stock).toBe(0);
  });
  it('a shortage that lasts sends the least happy away; the bound never leave', () => {
    const a = fresh();
    for (const id of ['elf', 'santa', 'sisyphus']) a.who[id] = { r: null, at: 0 };
    a.res.water = 0; a.res.food = 0;
    a.rooms.find((r) => r.type === 'water').stock = 0;
    for (let h = 0.5; h <= e.LEAVE_H - 0.5; h += 0.5) run(a, h); // looking in every half hour
    expect(e.housed(a)).toHaveLength(3);
    run(a, e.LEAVE_H + 0.2);
    expect(e.housed(a)).toHaveLength(2);
    expect(a.news[0].k).toBe('leave');
    for (let h = 5; h <= 12; h += 0.5) run(a, h); // you keep looking in: the shortage keeps counting
    expect(e.housed(a)).toEqual(['sisyphus']); // too busy pushing to notice
  });
  it('fed from the rooms\' own stock before anyone goes hungry', () => {
    const a = fresh();
    a.who.elf = { r: null, at: 0 };
    a.res.water = 0; a.res.food = 0;
    roomOfType(a, 'water').stock = 50; roomOfType(a, 'food').stock = 50;
    run(a, 6);
    expect(e.housed(a)).toEqual(['elf']);
    expect(a.short).toBe(0);
  });
  it('time away counts at most 12 hours, the close stops everything, and a re-settle changes nothing', () => {
    const a = fresh();
    a.who.nymph = { r: roomOfType(a, 'water').id, at: 0 };
    e.settle(a, 100 * H);
    expect(a.at).toBe(100 * H);
    const b = fresh();
    b.who.nymph = { r: roomOfType(b, 'water').id, at: 0 };
    e.settle(b, 10 * H, { open_ms: 0, from_ms: 50 * H, until_ms: 60 * H, close_ms: 5 * H });
    expect(b.at).toBe(5 * H);
    const snap = JSON.stringify(b);
    e.settle(b, 10 * H, { open_ms: 0, from_ms: 50 * H, until_ms: 60 * H, close_ms: 5 * H });
    expect(JSON.stringify(b)).toBe(snap);
  });
  it('the same seed breaks out the same incidents, hour by hour', () => {
    const make = () => {
      const a = staffed('food', ['ares', 'athena', 'eris']);
      a.res.power = 200; a.res.water = 200; a.res.food = 200;
      return a;
    };
    const a = make();
    const b = make();
    for (let h = 1; h <= 30; h += 1) e.settle(a, h * H); // in hourly bites
    e.settle(b, 12 * H); e.settle(b, 30 * H);              // in two
    expect(a.inc).toBe(b.inc);
  });
});

describe('rush, incidents, the gate, the Haven, merits, flaws, the day', () => {
  it('a rush fills the room or starts an incident: the same roll every time, riskier each time', () => {
    const make = () => {
      const a = fresh('rush');
      const pw = roomOfType(a, 'power');
      a.who.cyclops = { r: pw.id, at: 0 };
      return [a, pw];
    };
    const [a, pw] = make();
    const [b] = make();
    const ra = []; const rb = [];
    for (let i = 0; i < 6; i += 1) {
      ra.push(e.rush(a, pw.id, i * 60e3));
      if (pw.inc) pw.inc = null;
      const pb = roomOfType(b, 'power');
      rb.push(e.rush(b, pb.id, i * 60e3));
      if (pb.inc) pb.inc = null;
    }
    expect(ra.map((r) => r.incident)).toEqual(rb.map((r) => r.incident));
    expect(ra[5].risk).toBeGreaterThan(ra[0].risk);
    expect(e.rush(a, roomOfType(a, 'water').id, 0).error).toMatch(/κανείς/); // nobody works there
    expect(e.rush(a, roomOfType(a, 'dorm').id, 0).error).toBeTruthy();
  });
  it('rush spam keeps a short list (878 in a window once overflowed the stats column)', () => {
    const a = fresh('spam');
    const pw = roomOfType(a, 'power');
    a.who.cyclops = { r: pw.id, at: 0 };
    let last;
    for (let i = 0; i < 300; i += 1) { last = e.rush(a, pw.id, i * 2000); pw.inc = null; }
    expect(pw.rush.length).toBe(20);
    expect(last.risk).toBe(0.9);
  });
  it('an incident stops the room; taps count at most six a second; the crew puts it out in time', () => {
    const a = fresh();
    const food = roomOfType(a, 'food');
    a.who.elf = { r: food.id, at: 0 };
    food.inc = { kind: 'Φωτιά', hp: 10, max: 10, at: 0, tap: 0 };
    expect(e.fight(a, food.id, 1000, 1000).done).toBe(false); // one second: six taps, three points
    expect(food.inc.hp).toBeCloseTo(7, 6);
    expect(e.collect(a, food.id, 1000).error).toBeTruthy();
    a.res.power = 50;
    e.settle(a, 2 * H);
    expect(food.inc).toBe(null);
    expect(a.news.some((n) => n.k === 'ok')).toBe(true);
    expect(e.fight(a, food.id, 5, 2 * H).error).toBeTruthy();
  });
  it('the gate: someone knocks at once, waits a while, and still pays (less) to come in', () => {
    const a = fresh('gate');
    a.res.water = 200; a.res.food = 200; a.res.power = 200;
    e.settle(a, 60e3);
    expect(a.gate.id).toBeTruthy();
    const id = a.gate.id;
    expect(e.feeOf(a, id, false, true)).toBeGreaterThan(0);
    expect(e.admit(a, id, 0, false, 60e3, true).error).toMatch(/χιόνι/);
    const got = e.admit(a, id, RICH, false, 60e3, true);
    expect(got.fee).toBe(e.feeOf(a, id, false, true));
    expect(a.gate.id).toBe(null);
    expect(e.admit(a, 'elf', RICH, false, 60e3, true).error).toMatch(/πύλη/);
    const b = fresh('gate');
    b.res.water = 200; b.res.food = 200; b.res.power = 200;
    e.settle(b, 60e3);
    expect(b.gate.id).toBe(id); // the same seed, the same knock
    e.settle(b, 2 * H);
    expect(b.gate.k).toBeGreaterThan(3);
  });
  it('the gate: a waiting visitor is never swapped for the next knock before their wait is up', () => {
    const a = fresh('gate');
    a.res.water = 200; a.res.food = 200; a.res.power = 200;
    e.settle(a, 60e3);
    const id = a.gate.id;
    const until = a.gate.until;
    a.gate.next = 120e3; // the next knock comes long before the wait ends
    e.settle(a, 5 * 60e3);
    expect(a.gate.id).toBe(id);
    expect(a.gate.until).toBe(until);
  });
  it('the Haven rating: floors capped, raised with residents and snow; Cell and Laboratory want ••', () => {
    const a = fresh();
    a.unlocked = Object.keys(e.TYPES);
    expect(e.build(a, 'dorm', 4, 0, RICH, 0).error).toMatch(/Haven/);
    expect(e.unlock(fresh(), 'cell', RICH).error).toBeTruthy();
    expect(e.raiseHaven(a, RICH).error).toMatch(/ένοικους/);
    for (const id of ['elf', 'santa', 'snowman', 'nymph', 'satyr', 'cyclops', 'athena', 'hermes']) a.who[id] = { r: null, at: 0 };
    expect(e.raiseHaven(a, 1).error).toMatch(/χιόνι/);
    a.rooms.push({ id: 'rs', type: 'hatch', f: 1, x: 1, w: 1, lvl: 1, stock: 10, rush: [], inc: null });
    const worth = (10 * a.S) / 1000;
    expect(e.raiseHaven(a, RICH).cost).toBe(Math.ceil(S * 60 / 1000));
    expect(a.haven).toBe(2);
    expect(a.S).toBe(S * 2); // the house grew: everything pays (and costs) twice as much
    expect((a.rooms.find((r) => r.id === 'rs').stock * a.S) / 1000).toBeCloseTo(worth, 6); // waiting snow keeps its worth
    const b = fresh(); b.unlocked = ['cell']; b.haven = 1;
    expect(e.build(b, 'cell', 1, 1, RICH, 0).error).toMatch(/Haven ••/); // unlocked or not, the rating stands
    const c = fresh(); for (const id of Object.keys(a.who)) c.who[id] = { r: null, at: 0 };
    for (const id of ['minotaur', 'medusa', 'ares', 'hades', 'demeter', 'cerberus']) c.who[id] = { r: null, at: 0 };
    expect(e.unlock(c, 'cell', RICH).error).toMatch(/Haven ••/);
  });
  it('merits: Security lowers the odds, Watchmen put incidents out, Location lifts output, Machine Shop cuts prices', () => {
    const a = staffed('power', ['cyclops', 'ares']);
    const r = a.rooms.find((x) => x.id === 'rx');
    const before = e.riskOf(e.crew(a).get('rx'), {}, r, e.fxOf(a));
    const rate = e.rateOf(r, e.crew(a).get('rx'), e.fxOf(a));
    const price = e.buildCost(a, 'power');
    a.rooms.push({ id: 'm1', type: 'security', f: 3, x: 0, w: 1, lvl: 3, stock: 0, rush: [], inc: null });
    a.rooms.push({ id: 'm2', type: 'location', f: 3, x: 1, w: 1, lvl: 1, stock: 0, rush: [], inc: null });
    expect(e.riskOf(e.crew(a).get('rx'), {}, r, e.fxOf(a))).toBeCloseTo(before * (1 - 0.36), 9);
    expect(e.rateOf(r, e.crew(a).get('rx'), e.fxOf(a))).toBeCloseTo(rate * 1.1, 9);
    a.rooms.push({ id: 'm3', type: 'machineshop', f: 3, x: 2, w: 1, lvl: 2, stock: 0, rush: [], inc: null });
    expect(e.buildCost(a, 'power')).toBe(price); // nobody works the shop yet
    a.who.hephaestus = { r: 'm3', at: 0 };
    expect(e.buildCost(a, 'power')).toBeLessThan(price);
    expect(e.assign(a, 'elf', 'm1').error).toBeTruthy(); // not housed
    a.who.elf = { r: null, at: 0 };
    expect(e.assign(a, 'elf', 'm1').error).toMatch(/μόνο του/);
    expect(e.build(a, 'location', 4, 0, RICH, 0).error).toBeTruthy();
    expect(e.merge(a, 'm1', 0).error).toMatch(/merits/);
  });
  it('a Cell: locked residents do nothing, quarrel with nobody, eat half and never leave', () => {
    const a = fresh();
    a.haven = 2;
    a.rooms.push({ id: 'c1', type: 'cell', f: 1, x: 1, w: 1, lvl: 1, stock: 0, rush: [], inc: null });
    a.rooms.push({ id: 'd2', type: 'dorm', f: 1, x: 2, w: 1, lvl: 1, stock: 0, rush: [], inc: null });
    a.who.santa = { r: null, at: 0 }; a.who.cyclops = { r: null, at: 0 };
    expect(e.assign(a, 'santa', 'c1').ok).toBe(true);
    expect(e.assign(a, 'cyclops', 'c1').ok).toBe(true);
    a.who.elf = { r: null, at: 0 };
    expect(e.assign(a, 'elf', 'c1').error).toMatch(/χωράει/);
    const cr = e.crew(a).get('c1');
    expect(cr.beefs).toHaveLength(0);
    expect(cr.chaos).toBe(0);
    expect(cr.work).toBe(0);
    a.res = { power: 0, water: 0, food: 0, fuel: 0, blood: 0 };
    for (let h = 0.5; h <= 10; h += 0.5) e.settle(a, h * H); // watched the whole time
    expect(a.who.santa).toBeTruthy();
    expect(a.who.cyclops).toBeTruthy();
    expect(a.who.elf).toBeUndefined(); // the one outside the cell went
  });
  it('flaws: snow now, a lasting cost, bought off for half as much again', () => {
    const a = fresh();
    a.who.cyclops = { r: roomOfType(a, 'power').id, at: 0 };
    const got = e.flaw(a, 'shared', true, 0);
    expect(got.snow).toBe(Math.floor(S * 20 / 1000));
    const pw = roomOfType(a, 'machine') || null;
    expect(pw).toBe(null);
    a.rooms.push({ id: 'mm', type: 'machine', f: 1, x: 1, w: 1, lvl: 1, stock: 10, rush: [], inc: null });
    expect(e.collect(a, 'mm', 0).snow).toBeCloseTo(10 * S / 1000 * 0.9, 6);
    expect(e.flaw(a, 'creepy', true, 0).ok).toBe(true);
    expect(e.flaw(a, 'creepy', true, 0).error).toBeTruthy(); // one dot at most
    expect(e.flaw(a, 'creepy', false, 1).error).toMatch(/χιόνι/);
    expect(e.flaw(a, 'creepy', false, RICH).cost).toBe(Math.ceil(Math.floor(S * 12 / 1000) * 1.5));
    expect(a.flaws.creepy).toBeUndefined();
    expect(e.flaw(a, 'nope', true, 0).error).toBeTruthy();
  });
  it('three objectives a day, the same for the same house, paid once each', () => {
    const a = fresh('day');
    const d = e.daily(a, 0);
    expect(d.goals).toHaveLength(3);
    expect(new Set(d.goals.map((g) => g.k)).size).toBe(3);
    expect(e.daily(fresh('day'), 5 * H).goals.map((g) => g.k)).toEqual(d.goals.map((g) => g.k));
    const g = d.goals[0];
    expect(e.claim(a, 0, 0).error).toMatch(/φτάσει/);
    g.got = e.GOALS[g.k].n;
    const c = e.claim(a, 0, 0);
    expect(c.snow).toBe(Math.ceil(S * 12 / 1000));
    expect(e.claim(a, 0, 0).error).toMatch(/ήδη/);
    expect(e.claim(a, 7, 0).error).toBeTruthy();
    expect(e.daily(a, 30 * H).day).not.toBe(d.day); // a new day, new goals
  });
  it('the kiosk gives once an Athens day, a little snow in its range', () => {
    const a = fresh('kiosk');
    expect(e.describe(a, false, 0).kiosk).toBe(true);
    const k = e.kiosk(a, 0);
    expect(k.snow).toBeGreaterThanOrEqual(S * 8 / 1000);
    expect(k.snow).toBeLessThanOrEqual(S * 24 / 1000 + 1);
    expect(e.kiosk(a, 2 * H).error).toMatch(/αύριο/);
    expect(e.describe(a, false, 2 * H).kiosk).toBe(false);
    expect(a.st.kiosk).toBe(1);
    expect(e.kiosk(a, 30 * H).snow).toBeGreaterThan(0); // the next day
  });
});

describe('hunger while away', () => {
  const run = (a, hours) => e.settle(a, hours * H);
  const hungry = () => {
    const a = fresh();
    for (const id of ['elf', 'santa', 'snowman', 'nymph']) a.who[id] = { r: null, at: 0 };
    a.res.water = 0; a.res.food = 0; // nothing in store, and nothing makes any
    return a;
  };
  it('nobody leaves while you are away, however long the gap (up to the offline cap)', () => {
    const a = hungry();
    run(a, 12);
    expect(e.pop(a)).toBe(4);
    expect(a.short).toBeLessThanOrEqual(e.LEAVE_H / 2);
  });
  it('but a shortage you can see still costs residents', () => {
    const a = hungry();
    for (let i = 1; i <= 24; i += 1) run(a, i * 0.5); // looking in every half hour
    expect(e.pop(a)).toBeLessThan(4);
  });
});

describe('the strike', () => {
  it('during the party they work at the union pay share and incidents come 1.5x as often', () => {
    const at = { party: true, pay: 0.4 };
    expect(work('food', ['athena'], at)).toBeCloseTo(0.4 * work('food', ['athena']), 9);
    const cr = crew('food', ['ares', 'athena']);
    expect(e.riskOf(cr, at)).toBeGreaterThan(e.riskOf(cr, {}));
    expect(e.momentAt({ from_ms: 10, until_ms: 20, pay: 0.75 }, 15)).toEqual({ party: true, pay: 0.75, t: 15 });
    expect(e.momentAt({ from_ms: 10, until_ms: 20, pay: 0.75 }, 25)).toEqual({ party: false, pay: 1, t: 25 });
  });
  it('a Haven never works below the floor, however few joined the union', () => {
    expect(e.STRIKE_FLOOR).toBe(0.5);
    for (const pay of [0, 0.1, 0.25, undefined]) expect(e.momentAt({ from_ms: 10, until_ms: 20, pay }, 15).pay).toBe(0.5);
    expect(e.strikePay({ pay: 0.1 })).toBe(0.5);
    const a = fresh(); const b = fresh();
    e.settle(a, 4 * H, { from_ms: 0, until_ms: 10 * H, pay: 0 });
    e.settle(b, 4 * H, { from_ms: 0, until_ms: 10 * H, pay: 0.5 });
    expect(a.rooms.map((r) => r.stock)).toEqual(b.rooms.map((r) => r.stock)); // the same house, the same snow
  });
});

describe('mood, families, the γλέντι and the codex', () => {
  it('every family names real residents and a real effect, and can be completed', () => {
    const keys = Object.keys(e.fxOf(fresh()));
    for (const x of e.SETS) {
      for (const id of x.of) expect(e.BY_ID.has(id)).toBe(true);
      for (const k of Object.keys(x.fx)) expect(keys).toContain(k);
      expect(x.need).toBeLessThanOrEqual(x.of.length);
    }
  });
  it('a family living in the Haven, working or resting, lifts the whole Haven', () => {
    const a = fresh();
    a.who.melchior = { r: null, at: 0 };
    a.who.gaspar = { r: roomOfType(a, 'food').id, at: 0 };
    expect(e.setsOf(a).find((x) => x.id === 'magi').on).toBe(false);
    expect(e.fxOf(a).build).toBe(0);
    a.who.balthazar = { r: null, at: 0 };
    expect(e.setsOf(a).find((x) => x.id === 'magi')).toMatchObject({ on: true, have: ['melchior', 'gaspar', 'balthazar'] });
    expect(e.fxOf(a).build).toBeCloseTo(0.1);
  });
  it('mood is part of the work: a γλέντι lifts it for two hours, then it ends', () => {
    const a = fresh();
    const food = roomOfType(a, 'food');
    a.who.elf = { r: food.id, at: 0 };
    const before = e.crew(a, { t: 0 }).get(food.id);
    expect(e.glenti(a, food.id, 1, 0).error).toMatch(/χιόνι/);
    expect(e.glenti(a, roomOfType(a, 'dorm').id, RICH, 0).error).toBeTruthy();
    const g = e.glenti(a, food.id, RICH, 0);
    expect(g.cost).toBe(Math.ceil(S * 6 / 1000));
    expect(e.glenti(a, food.id, RICH, H).error).toMatch(/κρατάει/);
    const during = e.crew(a, { t: H }).get(food.id);
    expect(during.each[0].happy).toBe(Math.min(100, before.each[0].happy + 25));
    expect(during.work).toBeGreaterThan(before.work);
    expect(e.crew(a, { t: 3 * H }).get(food.id).work).toBeCloseTo(before.work);
  });
  it('the codex remembers everyone ever let in, even after they leave', () => {
    const a = fresh();
    a.rooms.push({ id: 'd2', type: 'dorm', f: 1, x: 1, w: 1, lvl: 3, stock: 0, rush: [], inc: null });
    expect(e.admit(a, 'elf', RICH, false, 0).ok).toBe(true);
    expect(e.evict(a, 'elf').ok).toBe(true);
    expect(e.describe(a, false, 0).met).toContain('elf');
  });
});

describe('Haven moments for the stats (note / track)', () => {
  it('a beef is noted once per house, with the game time it began', () => {
    const a = staffed('power', ['santa', 'cyclops']);
    e.settle(a, 2 * H);
    const beefs = a.ev.filter(([k]) => k === 'ely_beef');
    expect(beefs).toEqual([['ely_beef', 'cyclops~santa', null, 0]]);
    a.ev = [];
    e.settle(a, 4 * H);
    expect(a.ev.filter(([k]) => k === 'ely_beef')).toEqual([]); // once per house
  });
  it('the Blue Rose pair is noted when Evander and Halanor share a room', () => {
    const a = staffed('power', ['evander', 'halanor']);
    e.settle(a, 1 * H);
    expect(a.ev.map(([k, ref]) => `${k}:${ref}`)).toContain('ely_pair:evander~halanor');
  });
});
