// Κάλαντα through the API: the street of havens, a song judged by the server clock,
// one treat per haven per night, the host told who sang.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';

const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser } = require('./setup/helpers');
const { setSetting } = require('../utils/settings');
const g = require('../services/snowGame');

let pool, app, ann, bob, annId; // eslint-disable-line no-unused-vars
const as = (u) => (method, url, payload) => app.inject({ method, url, payload, headers: { cookie: u.cookie } });
const today = () => g.athens(Date.now()).date;
// moves Bob's song start back `ms`, as if he had been playing that long
const age = async (u, ms) => {
  const [[row]] = await pool.query('SELECT g.stats FROM snow_game g JOIN characters c ON c.id = g.character_id WHERE c.user_id = ?', [u.user.id]);
  const st = JSON.parse(row.stats);
  st.carol_run.at -= ms;
  await pool.query('UPDATE snow_game g JOIN characters c ON c.id = g.character_id SET g.stats = ? WHERE c.user_id = ?', [JSON.stringify(st), u.user.id]);
};

describe('Κάλαντα route', () => {
  beforeAll(async () => {
    pool = await setupTestDatabase();
    await truncateAll();
    for (const t of ['snow_game', 'snow_activity', 'snow_events', 'snow_carol_runs', 'domain_claims']) await pool.query(`DELETE FROM ${t}`);
    app = buildTestApp(pool);
    await app.ready();
    ann = await registerUser(app);
    bob = await registerUser(app);
    const rich = JSON.stringify({ backgrounds: [{ id: 'backgrounds_resources__resources', name: 'Resources', dots: 5 }] });
    const [a] = await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, 'Ann', 'Toreador', ?, 0)", [ann.user.id, rich]);
    annId = a.insertId;
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, 'Bob', 'Brujah', '{}', 0)", [bob.user.id]);
    const cara = await registerUser(app);
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, 'Cara', 'Malkavian', '{}', 0)", [cara.user.id]);
    const [n1] = await pool.query("INSERT INTO npcs (name, clan, sheet, is_hidden) VALUES ('Visible NPC', 'Ventrue', '{}', 0)");
    const [n2] = await pool.query("INSERT INTO npcs (name, clan, sheet, is_hidden) VALUES ('Hidden NPC', 'Ventrue', '{}', 1)");
    await pool.query(
      `INSERT INTO domain_claims (division, owner_character_id, owner_npc_id, owner_name, color) VALUES
        (1, ?, NULL, 'Ann', '#ff0000'), (2, ?, NULL, 'Ann', '#ff0000'), (3, NULL, ?, 'Visible NPC', '#00ff00'), (4, NULL, ?, 'Hidden NPC', '#0000ff')`,
      [annId, annId, n1.insertId, n2.insertId]
    );
    await setSetting('snow_enabled', 'true');
    await setSetting('snow_carol_days', '[]');
    for (const u of [ann, bob]) await as(u)('POST', '/api/snow/golden');
    // Bob makes snow, so treats are minutes of real production, not the floor for beginners
    await pool.query('UPDATE snow_game g JOIN characters c ON c.id = g.character_id SET g.helpers = ? WHERE c.user_id = ?', [JSON.stringify({ ghoul: 1000 }), bob.user.id]);
  });
  afterAll(async () => { await setSetting('snow_carol_days', '[]'); await setSetting('snow_enabled', 'false'); await app.close(); await teardownTestDatabase(); });

  it('stays hidden on other days', async () => {
    expect((await as(bob)('GET', '/api/snow/carols')).statusCode).toBe(404);
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'start', host: `c:${annId}`, song: 'jingle', speed: 0 })).statusCode).toBe(404);
    expect((await as(bob)('GET', '/api/snow/me')).json().carols).toBeUndefined();
  });

  it('lists everyone (one door each), public NPCs only, never your own, never the Resources', async () => {
    await setSetting('snow_carol_days', JSON.stringify([today()]));
    expect((await as(bob)('GET', '/api/snow/me')).json().carols).toEqual({ open: true });
    const street = (await as(bob)('GET', '/api/snow/carols')).json();
    const names = street.hosts.map((h) => h.name);
    expect(names).toEqual(expect.arrayContaining(['Ann', 'Cara', 'Visible NPC']));
    expect(names).not.toContain('Hidden NPC');
    expect(names).not.toContain('Bob');
    expect(new Set(street.hosts.map((h) => h.key)).size).toBe(street.hosts.length); // one door each
    const door = street.hosts.find((h) => h.name === 'Ann');
    expect(door).toMatchObject({ key: `c:${annId}`, divisions: [1, 2], paid: false, npc: false, owner: true, orn: false });
    expect(door.own).toEqual({ id: `h:c:${annId}`, title: 'Κάλαντα για Ann' });
    expect(door.song).toBe(door.own.id); // a haven asks for its own song
    expect(street.hosts.find((h) => h.name === 'Cara')).toMatchObject({ divisions: [], owner: false, own: null }); // no haven: a carol
    expect(door).not.toHaveProperty('res');
    expect(JSON.stringify(street)).not.toMatch(/"res"|Resources/);
    const annSees = (await as(ann)('GET', '/api/snow/carols')).json().hosts.map((h) => h.name);
    expect(annSees).toEqual(expect.arrayContaining(['Bob', 'Cara']));
    expect(annSees).not.toContain('Ann');
  });

  it('judges by the server clock and pays once per haven per night', async () => {
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'start', host: `c:${annId}`, song: 'jingle', speed: 4 })).statusCode).toBe(400); // not unlocked
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'start', host: `c:${annId}`, song: 'nope', speed: 0 })).statusCode).toBe(400);
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'start', host: 'c:999999', song: 'jingle', speed: 0 })).statusCode).toBe(404);
    // a haven's own song only at that haven
    const streetNow = (await as(bob)('GET', '/api/snow/carols')).json();
    const caraKey = streetNow.hosts.find((h) => h.name === 'Cara').key;
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'start', host: caraKey, song: `h:c:${annId}`, speed: 0 })).statusCode).toBe(400);

    // claiming every tile the moment the song starts: nothing had reached the line yet
    let r = (await as(bob)('POST', '/api/snow/carols', { action: 'start', host: `c:${annId}`, song: 'jingle', speed: 0 })).json();
    expect(r.run.tiles.length).toBeGreaterThan(r.run.song_tiles);
    r = (await as(bob)('POST', '/api/snow/carols', { action: 'finish', run: r.run.id, hits: 9999, encore: 9999 })).json();
    expect(r.result).toMatchObject({ grade: 'F', reward: 0, encore: 0, orn_new: false });

    // a real song (Ann's own): every tile, then a few encore tiles
    const start = (await as(bob)('POST', '/api/snow/carols', { action: 'start', host: `c:${annId}`, song: `h:c:${annId}`, speed: 0 })).json();
    await age(bob, start.run.song_end_ms + 3000);
    const before = start.balance;
    r = (await as(bob)('POST', '/api/snow/carols', { action: 'finish', run: start.run.id, hits: start.run.song_tiles, encore: 3 })).json();
    expect(r.result).toMatchObject({ grade: 'S', perfect: true, encore: 3, score: start.run.song_tiles + 3, repeat: false, orn_new: true, orn_count: 1 });
    expect(r.result.reward).toBeGreaterThan(0);
    expect(r.result.treat).toBeTruthy();
    expect(r.balance).toBeGreaterThanOrEqual(before + r.result.reward - 1);
    expect(r.achievements.find((a) => a.id === 'carol_perfect').earned).toBe(true);
    // the same run can't be finished twice
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'finish', run: start.run.id, hits: 1 })).statusCode).toBe(409);

    const firstReward = r.result.reward;
    // the same door again tonight: still pays, a quarter (no new light)
    const again = (await as(bob)('POST', '/api/snow/carols', { action: 'start', host: `c:${annId}`, song: `h:c:${annId}`, speed: 0 })).json();
    await age(bob, again.run.song_end_ms + 3000);
    r = (await as(bob)('POST', '/api/snow/carols', { action: 'finish', run: again.run.id, hits: again.run.song_tiles })).json();
    expect(r.result).toMatchObject({ grade: 'S', repeat: true, orn_new: false });
    expect(r.result.reward).toBeGreaterThan(0);
    expect(r.result.reward).toBeLessThan(firstReward);

    const street = (await as(bob)('GET', '/api/snow/carols')).json();
    expect(street.hosts.find((h) => h.name === 'Ann')).toMatchObject({ paid: true, orn: true });
    expect(street.orn_count).toBe(1);
    expect(street.board[0]).toMatchObject({ name: 'Bob', me: true });
    expect(street.paid_s).toBeGreaterThan(0);
  });

  it('tells the host who sang, once', async () => {
    expect((await as(ann)('GET', '/api/snow/me')).json().carolers).toEqual(['Bob']);
    expect((await as(ann)('GET', '/api/snow/me')).json().carolers).toEqual([]);
  });

  it('keeps every song in snow_carol_runs, left songs too, and Admin > Snow shows them', async () => {
    // a song started and left (another door knocked) is kept, ungraded
    await as(bob)('POST', '/api/snow/carols', { action: 'start', host: `c:${annId}`, song: 'silent', speed: 0 });
    await as(bob)('POST', '/api/snow/carols', { action: 'start', host: `c:${annId}`, song: 'jingle', speed: 0 });
    const [rows] = await pool.query(
      'SELECT r.* FROM snow_carol_runs r JOIN characters c ON c.id = r.character_id WHERE c.user_id = ? ORDER BY r.id', [bob.user.id]);
    expect(rows.map((x) => x.grade)).toEqual(['F', 'S', 'S', null]);
    expect(rows[0]).toMatchObject({ host: `c:${annId}`, host_name: 'Ann', song: 'jingle', speed: 0, score: 0, reward: 0, again: 0 });
    expect(rows[1]).toMatchObject({ song: `h:c:${annId}`, perfect: 1, encore: 3, first_treat: 1, again: 0, orn_new: 1, expired: 0 });
    expect(rows[1].reward).toBeGreaterThan(0);
    expect(rows[1].ended_at.getTime()).toBeGreaterThan(rows[1].started_at.getTime());
    expect(rows[2]).toMatchObject({ first_treat: 0, again: 1, orn_new: 0 });
    expect(rows[3]).toMatchObject({ song: 'silent', ended_at: null });

    const { buildSnowStats } = require('../services/snowStats');
    const stats = await buildSnowStats(pool, new Date(), { doors: [{ key: `c:${annId}`, name: 'Ann' }] });
    const sec = stats.sections.find((x) => x.id === 'carols');
    const card = (id) => sec.cards.find((c) => c.id === id);
    expect(card('snow.carols.sung').value).toBe('3');
    expect(card('snow.carols.a.best')).toMatchObject({ name: 'Bob' });
    expect(card('snow.carols.a.best').value).toMatch(/Κάλαντα για Ann/);
    expect(card('snow.carols.hosts').items[0]).toMatchObject({ name: 'Ann' });
    expect(card('snow.carols.recent').items[0].value).toMatch(/left mid-song/);
  });
});
