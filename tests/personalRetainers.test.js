// tests/personalRetainers.test.js: Retainers dots on a character's own sheet pay
// for building personal retainers; only tiers past them cost XP (3 each).
const { buildTestApp } = require('./setup/testApp');
const { setupTestDatabase, getTestPool } = require('./setup/testDb');
const { registerUser } = require('./setup/helpers');

let app, pool;
const T1 = {
  attributes: { Strength: 2, Wits: 2 },
  skills: { Brawl: 2, Drive: 2, Streetwise: 2, Stealth: 1, Larceny: 1, Insight: 1, Awareness: 1, Firearms: 1 },
};
const T2 = {
  attributes: { Strength: 3, Wits: 3, Dexterity: 2, Stamina: 2, Resolve: 2 },
  skills: {
    Brawl: 3, Drive: 3, Streetwise: 3, Stealth: 2, Larceny: 2, Insight: 2, Awareness: 2,
    Firearms: 1, Melee: 1, Athletics: 1, Intimidation: 1, Persuasion: 1,
  },
};

async function player(name, xp, merits) {
  const u = await registerUser(app, { displayName: name });
  const [r] = await pool.query('INSERT INTO characters (user_id, name, clan, xp, sheet) VALUES (?,?,?,?,?)',
    [u.user.id, name, 'Hecata', xp, JSON.stringify({ advantages: { merits, flaws: [] } })]);
  return { ...u, id: r.insertId };
}
const build = (p, name, tier) => app.inject({
  method: 'POST', url: `/api/characters/${p.id}/retainers`, headers: { cookie: p.cookie }, payload: { name, tier, sheet: tier === 1 ? T1 : T2 },
});
const xpOf = async (p) => (await pool.query('SELECT xp FROM characters WHERE id=?', [p.id]))[0][0].xp;

beforeAll(async () => {
  await setupTestDatabase();
  pool = getTestPool();
  app = buildTestApp(pool);
  await app.ready();
});
afterAll(async () => { if (app) await app.close(); });

describe('personal retainers and sheet dots', () => {
  it('builds free from dots saved without an id, then charges only past them', async () => {
    const p = await player('Dots', 0, [{ name: 'Retainers', dots: 3 }]);
    expect((await build(p, 'First', 2)).statusCode).toBe(200);
    const over = await build(p, 'Second', 2);
    expect(over.statusCode).toBe(400);
    expect(JSON.parse(over.body).error).toMatch(/need 3,/);
    expect((await build(p, 'Third', 1)).statusCode).toBe(200);
    expect(await xpOf(p)).toBe(0);
  });

  it('upgrades with the remaining dots', async () => {
    const p = await player('Up', 0, [{ id: 'backgrounds_retainers__retainers', name: 'Retainers', dots: 2 }]);
    const { id } = JSON.parse((await build(p, 'Valet', 1)).body);
    const up = await app.inject({ method: 'PUT', url: `/api/retainers/${id}/upgrade`, headers: { cookie: p.cookie }, payload: { name: 'Valet', tier: 2, sheet: T2 } });
    expect(up.statusCode).toBe(200);
    expect(await xpOf(p)).toBe(0);
  });

  it('charges full price without dots, Stalkers included', async () => {
    const p = await player('None', 10, [{ id: 'backgrounds_retainers__stalkers', name: 'Stalkers', dots: 1 }]);
    expect((await build(p, 'Paid', 2)).statusCode).toBe(200);
    expect(await xpOf(p)).toBe(4);
  });

  it('never spends the same dots twice in a race', async () => {
    const p = await player('Race', 0, [{ name: 'Retainers', dots: 2 }]);
    const res = await Promise.all([build(p, 'A', 2), build(p, 'B', 2)]);
    expect(res.map((r) => r.statusCode).sort()).toEqual([200, 400]);
  });
});

describe('contributing Retainers dots that are in use', () => {
  const ENTRY = 'backgrounds_retainers__retainers';
  const call = (p, url, payload) => app.inject({ method: 'POST', url, headers: { cookie: p.cookie }, payload });
  async function coterieWith(first, name) {
    const mates = [first, await player(`${name} B`, 0, []), await player(`${name} C`, 0, [])];
    const res = await call(first, '/api/coteries', {
      name, domain_id: 7, traits: { chasse: 2, lien: 1, portillon: 0 }, backgrounds: [], merits: [], flaws: [],
      points_per_member: 1, bonus_points: 0, members: mates.map((m) => ({ user_id: m.user.id })),
    });
    return JSON.parse(res.body).coterie.id;
  }
  const dotsLeft = async (p) => {
    const { sheet } = (await pool.query('SELECT sheet FROM characters WHERE id=?', [p.id]))[0][0];
    return (typeof sheet === 'string' ? JSON.parse(sheet) : sheet).advantages.merits.length;
  };

  it('refuses, then moves the retainer in with them on agreement, so the dots count once', async () => {
    const p = await player('Giver', 0, [{ id: ENTRY, name: 'Retainers', dots: 2 }]);
    expect((await build(p, 'Butler', 2)).statusCode).toBe(200);
    const cid = await coterieWith(p, 'Bring Coterie');

    const no = await call(p, `/api/coteries/${cid}/contribute`, { character_entry_id: ENTRY });
    expect(no.statusCode).toBe(409);
    expect(JSON.parse(no.body)).toMatchObject({ code: 'RETAINER_DOTS_IN_USE', can_bring: true });
    expect(await dotsLeft(p)).toBe(1);

    const yes = await call(p, `/api/coteries/${cid}/contribute`, { character_entry_id: ENTRY, bring_retainers: true });
    expect(yes.statusCode).toBe(200);
    expect(await dotsLeft(p)).toBe(0);
    const [[r]] = await pool.query("SELECT character_id, coterie_id FROM retainers WHERE name='Butler'");
    expect(r).toEqual({ character_id: null, coterie_id: cid });
    // No spare dots on either side.
    expect((await call(p, `/api/coteries/${cid}/retainers`, { name: 'Twin', tier: 1, sheet: T1 })).statusCode).toBe(400);
    expect((await build(p, 'Twin', 1)).statusCode).toBe(400);
  });

  it('leaves unused dots, and retainers paid with XP, alone', async () => {
    const free = await player('Free', 0, [{ id: ENTRY, name: 'Retainers', dots: 2 }]);
    const c1 = await coterieWith(free, 'Unused Coterie');
    expect((await call(free, `/api/coteries/${c1}/contribute`, { character_entry_id: ENTRY })).statusCode).toBe(200);

    // Two dots, Tier 2 (free) + Tier 1 (paid): only the Tier 2 goes.
    const mix = await player('Mix', 3, [{ id: ENTRY, name: 'Retainers', dots: 2 }]);
    await build(mix, 'Mix Free', 2);
    expect((await build(mix, 'Mix Paid', 1)).statusCode).toBe(200);
    const c2 = await coterieWith(mix, 'Mixed Coterie');
    expect((await call(mix, `/api/coteries/${c2}/contribute`, { character_entry_id: ENTRY, bring_retainers: true })).statusCode).toBe(200);
    const [left] = await pool.query('SELECT name FROM retainers WHERE character_id=?', [mix.id]);
    expect(left.map((r) => r.name)).toEqual(['Mix Paid']);
  });
});
