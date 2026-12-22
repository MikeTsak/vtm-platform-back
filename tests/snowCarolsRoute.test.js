// Κάλαντα through the API: the street of doors, a song judged by the server clock,
// a solo at an NPC door that answers itself, a παρέα of three at a player's door
// that its leader sends and the host answers, treats collected once, a door that
// answers itself when the host doesn't, practice kept but never paid.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';

const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser } = require('./setup/helpers');
const { setSetting } = require('../utils/settings');
const g = require('../services/snowGame');
const carols = require('../services/snowCarols');

let pool, app, ann, bob, cara, dan, annId, npcKey;
const as = (u) => (method, url, payload) => app.inject({ method, url, payload, headers: { cookie: u.cookie } });
const today = () => g.athens(Date.now()).date;
// moves a player's song start back `ms`, as if they had been playing that long
const age = async (u, ms) => {
  const [[row]] = await pool.query('SELECT g.stats FROM snow_game g JOIN characters c ON c.id = g.character_id WHERE c.user_id = ?', [u.user.id]);
  const st = JSON.parse(row.stats);
  st.carol_run.at -= ms;
  await pool.query('UPDATE snow_game g JOIN characters c ON c.id = g.character_id SET g.stats = ? WHERE c.user_id = ?', [JSON.stringify(st), u.user.id]);
};
// plays a started run to the end, every song tile hit
const play = async (u, run, extra = {}) => {
  await age(u, run.song_end_ms + 3000);
  return (await as(u)('POST', '/api/snow/carols', { action: 'finish', run: run.id, hit: [...Array(run.song_tiles).keys()], ...extra })).json();
};

let prevCacheMs;
describe('Κάλαντα route', () => {
  beforeAll(async () => {
    prevCacheMs = process.env.SNOW_CACHE_MS;
    process.env.SNOW_CACHE_MS = '0'; // the street's caches (doors, the tree, the voices) read fresh every call
    pool = await setupTestDatabase();
    await truncateAll();
    for (const t of ['snow_game', 'snow_activity', 'snow_events', 'snow_carol_runs', 'snow_carol_groups', 'snow_carol_parts', 'domain_claims']) await pool.query(`DELETE FROM ${t}`);
    app = buildTestApp(pool);
    await app.ready();
    ann = await registerUser(app);
    bob = await registerUser(app);
    cara = await registerUser(app);
    dan = await registerUser(app);
    const rich = JSON.stringify({ backgrounds: [{ id: 'backgrounds_resources__resources', name: 'Resources', dots: 5 }] });
    const [a] = await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, 'Ann', 'Toreador', ?, 0)", [ann.user.id, rich]);
    annId = a.insertId;
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, 'Bob', 'Brujah', '{}', 0)", [bob.user.id]);
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, 'Cara', 'Malkavian', '{}', 0)", [cara.user.id]);
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, 'Dan', 'Gangrel', '{}', 0)", [dan.user.id]);
    const [n1] = await pool.query("INSERT INTO npcs (name, clan, sheet, is_hidden) VALUES ('Visible NPC', 'Ventrue', '{}', 0)");
    const [n2] = await pool.query("INSERT INTO npcs (name, clan, sheet, is_hidden) VALUES ('Hidden NPC', 'Ventrue', '{}', 1)");
    npcKey = `n:${n1.insertId}`;
    await pool.query(
      `INSERT INTO domain_claims (division, owner_character_id, owner_npc_id, owner_name, color) VALUES
        (1, ?, NULL, 'Ann', '#ff0000'), (2, ?, NULL, 'Ann', '#ff0000'), (3, NULL, ?, 'Visible NPC', '#00ff00'), (4, NULL, ?, 'Hidden NPC', '#0000ff')`,
      [annId, annId, n1.insertId, n2.insertId]
    );
    await setSetting('snow_enabled', 'true');
    await setSetting('snow_carol_days', '[]');
    for (const u of [ann, bob, cara, dan]) await as(u)('POST', '/api/snow/golden');
    // the singers make snow, so treats are minutes of real production, not the floor for beginners
    for (const u of [bob, cara, dan]) {
      await pool.query('UPDATE snow_game g JOIN characters c ON c.id = g.character_id SET g.helpers = ? WHERE c.user_id = ?', [JSON.stringify({ ghoul: 1000 }), u.user.id]);
    }
  });
  afterAll(async () => { if (prevCacheMs === undefined) delete process.env.SNOW_CACHE_MS; else process.env.SNOW_CACHE_MS = prevCacheMs; /* another file in this process may rely on it */ await setSetting('snow_carol_days', '[]'); await setSetting('snow_enabled', 'false'); await app.close(); await teardownTestDatabase(); });

  it('stays hidden on other days (practice too needs the tab)', async () => {
    expect((await as(bob)('GET', '/api/snow/carols')).statusCode).toBe(404);
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'start', host: `c:${annId}`, song: 'jingle', speed: 0, part: 'melody' })).statusCode).toBe(404);
    expect((await as(bob)('GET', '/api/snow/me')).json().carols).toBeUndefined();
  });

  it('lists everyone (one door each), public NPCs only, never your own, never the Resources', async () => {
    await setSetting('snow_carol_days', JSON.stringify([today()]));
    expect((await as(bob)('GET', '/api/snow/me')).json().carols).toEqual({ open: true });
    const street = (await as(bob)('GET', '/api/snow/carols')).json();
    const names = street.hosts.map((h) => h.name);
    expect(names).toEqual(expect.arrayContaining(['Ann', 'Cara', 'Dan', 'Visible NPC']));
    expect(names).not.toContain('Hidden NPC');
    expect(names).not.toContain('Bob');
    expect(new Set(street.hosts.map((h) => h.key)).size).toBe(street.hosts.length);
    const door = street.hosts.find((h) => h.name === 'Ann');
    expect(door).toMatchObject({ key: `c:${annId}`, divisions: [1, 2], paid: false, npc: false, owner: true, orn: false, voice: null, lit: 0, parea: null });
    expect(door.own).toEqual({ id: `h:c:${annId}`, title: 'Κάλαντα για Ann' });
    expect(JSON.stringify(street)).not.toMatch(/"res"|"user_id"|Resources/);
    expect(street.songs.filter((x) => x.greek).map((x) => x.id)).toEqual(['kalin', 'kerkyra', 'thraki']);
    expect(street.parts.map((p) => p.id)).toEqual(['melody', 'triangle', 'bass', 'second']);
    expect(street.goal).toMatchObject({ count: 0, sang: false });
    expect(street).toMatchObject({ open: [], mine: [], inbox: [] });
  });

  it('a solo at an NPC door: judged by the clock, paid, and the door answers at once', async () => {
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'start', host: npcKey, song: 'kalin', speed: 4, part: 'melody' })).statusCode).toBe(400); // not unlocked
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'start', host: npcKey, song: 'kalin', speed: 0, part: 'tuba' })).statusCode).toBe(400);
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'start', host: npcKey, song: `h:c:${annId}`, speed: 0, part: 'melody' })).statusCode).toBe(400); // Ann's song only at Ann's
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'start', host: 'c:999999', song: 'kalin', speed: 0, part: 'melody' })).statusCode).toBe(404);

    // claiming every tile the moment the song starts: nothing had reached the line yet
    let r = (await as(bob)('POST', '/api/snow/carols', { action: 'start', host: npcKey, song: 'kalin', speed: 0, part: 'melody' })).json();
    expect(r.run.tiles.length).toBeGreaterThan(r.run.song_tiles);
    expect(r.run.lyrics[0][1]).toBe('Καλήν εσπέραν άρχοντες');
    r = (await as(bob)('POST', '/api/snow/carols', { action: 'finish', run: r.run.id, hit: [...Array(r.run.song_tiles).keys()], encore: 9999 })).json();
    expect(r.result).toMatchObject({ grade: 'F', reward: 0, encore: 0, orn_new: false });
    expect(r.group).toMatchObject({ solo: true, status: 'answered', by: 'auto', answer: 'shut' });

    const start = (await as(bob)('POST', '/api/snow/carols', { action: 'start', host: npcKey, song: 'kalin', speed: 0, part: 'melody' })).json();
    r = await play(bob, start.run, { encore: 3 });
    expect(r.result).toMatchObject({ grade: 'S', perfect: true, encore: 3, repeat: false, orn_new: true, voice_new: true });
    expect(r.result.reward).toBeGreaterThan(0);
    expect(r.group).toMatchObject({ status: 'answered', by: 'auto', answer: 'encore', my_part: 'melody' });
    expect(r.group.line).toContain('Visible NPC');
    // the door's treat came with it, once
    expect(r.treats).toHaveLength(1); // the shut door's nothing was collected with the first song
    const treat = r.treats.find((t) => t.group === r.group.id);
    expect(treat.amount).toBeGreaterThan(0);
    expect(treat.treat).toBeTruthy();
    expect(r.achievements.find((x) => x.id === 'carol_perfect').earned).toBe(true);
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'finish', run: start.run.id, hit: [1] })).statusCode).toBe(409);
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'collect' })).json().treats).toEqual([]);

    const street = (await as(bob)('GET', '/api/snow/carols')).json();
    expect(street.hosts.find((h) => h.key === npcKey)).toMatchObject({ paid: true, orn: true, voice: { name: 'Bob', me: true }, lit: 2 });
    expect(street.board[0]).toMatchObject({ name: 'Bob', me: true });
    expect(street.goal).toMatchObject({ count: 1, sang: true });
    expect(street.mine.length).toBe(2);
  });

  let parea;
  it('a παρέα at Ann\'s door: one part each, the leader sends it, Ann hears and answers, everyone collects once', async () => {
    const open = (await as(bob)('POST', '/api/snow/carols', { action: 'start', host: `c:${annId}`, song: 'thraki', speed: 0, part: 'melody', mode: 'parea' })).json();
    parea = open.run.group;
    expect(parea).toBeGreaterThan(0);
    // Cara sees it on the street and takes the τρίγωνο; the melody is Bob's
    const street = (await as(cara)('GET', '/api/snow/carols')).json();
    const seen = street.open.find((x) => x.id === parea);
    expect(seen.parts.find((p) => p.part === 'melody')).toMatchObject({ name: 'Bob', done: false });
    expect(street.hosts.find((h) => h.name === 'Ann').parea).toBe(parea);
    expect((await as(cara)('POST', '/api/snow/carols', { action: 'start', group: parea, part: 'melody', speed: 0 })).statusCode).toBe(409);
    const tri = (await as(cara)('POST', '/api/snow/carols', { action: 'start', group: parea, part: 'triangle', speed: 0 })).json();
    expect(tri.run.part).toBe('triangle');
    expect(tri.run.tiles.every((x) => x.p === 0)).toBe(true);
    expect(tri.run.accomp).toEqual([]); // nobody had finished yet
    // Ann can't sing at her own door
    expect((await as(ann)('POST', '/api/snow/carols', { action: 'start', group: parea, part: 'bass', speed: 0 })).statusCode).toBe(404);

    expect((await play(bob, open.run)).group).toMatchObject({ status: 'open', solo: false, leader: true });
    // Dan joins after Bob finished: he plays along with Bob's melody
    const bass = (await as(dan)('POST', '/api/snow/carols', { action: 'start', group: parea, part: 'bass', speed: 0 })).json();
    expect(bass.run.accomp).toHaveLength(1);
    expect(bass.run.accomp[0]).toMatchObject({ part: 'melody', name: 'Bob' });
    expect(bass.run.accomp[0].notes.length).toBe(open.run.song_tiles);
    await play(cara, tri.run);
    // a player can't take two parts of one παρέα
    expect((await as(cara)('POST', '/api/snow/carols', { action: 'start', group: parea, part: 'second', speed: 0 })).statusCode).toBe(409);
    const danDone = await play(dan, bass.run);
    expect(danDone.group.parts.filter((p) => p.done).map((p) => p.part)).toEqual(['melody', 'triangle', 'bass']);
    expect(danDone.group.status).toBe('open'); // the second voice is still free

    // only the leader sends it
    expect((await as(cara)('POST', '/api/snow/carols', { action: 'send', group: parea })).statusCode).toBe(404);
    expect((await as(ann)('POST', '/api/snow/carols', { action: 'answer', group: parea, answer: 'open', line: 0 })).statusCode).toBe(409); // not sent yet
    const sent = (await as(bob)('POST', '/api/snow/carols', { action: 'send', group: parea })).json();
    expect(sent.group.status).toBe('sent');
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'send', group: parea })).statusCode).toBe(409);

    // Ann is told, sees it waiting, listens
    const me = (await as(ann)('GET', '/api/snow/me')).json();
    expect(me.carolers.sort()).toEqual(['Bob', 'Cara', 'Dan']);
    expect(me.carol_wait).toBe(1);
    expect((await as(ann)('GET', '/api/snow/me')).json().carolers).toEqual([]); // once
    const inbox = (await as(ann)('GET', '/api/snow/carols')).json().inbox;
    expect(inbox.map((x) => x.id)).toEqual([parea]);
    expect(inbox[0].auto_ms).toBeGreaterThan(Date.now());
    const perf = (await as(ann)('GET', `/api/snow/carols/group/${parea}`)).json();
    expect(perf.parts.map((p) => p.part)).toEqual(['melody', 'triangle', 'bass']);
    expect(perf.parts.every((p) => p.notes.length > 10)).toBe(true);
    expect(perf.lyrics[0][1]).toBe('Χριστός γεννάται, χαρά στον κόσμο');
    expect((await as(dan)('GET', `/api/snow/carols/group/${parea}`)).statusCode).toBe(200);
    // nobody else may listen in
    const eve = await registerUser(app);
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, 'Eve', 'Ravnos', '{}', 0)", [eve.user.id]);
    expect((await as(eve)('GET', `/api/snow/carols/group/${parea}`)).statusCode).toBe(404);

    // only Ann answers, once, with a line from the list
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'answer', group: parea, answer: 'open', line: 0 })).statusCode).toBe(404);
    expect((await as(ann)('POST', '/api/snow/carols', { action: 'answer', group: parea, answer: 'open', line: 99 })).statusCode).toBe(400);
    const ans = (await as(ann)('POST', '/api/snow/carols', { action: 'answer', group: parea, answer: 'encore', line: 1 })).json();
    expect(ans.answered).toMatchObject({ status: 'answered', answer: 'encore', by: 'host', line: carols.HOST_LINES.encore[1] });
    expect(ans.host_paid).toBeGreaterThan(0);
    expect((await as(ann)('POST', '/api/snow/carols', { action: 'answer', group: parea, answer: 'shut', line: 0 })).statusCode).toBe(409);

    // Bob collects on the street, Cara on her next /me; nobody twice
    const got = (await as(bob)('POST', '/api/snow/carols', { action: 'collect' })).json();
    expect(got.treats).toHaveLength(1);
    expect(got.treats[0]).toMatchObject({ group: parea, answer: 'encore', by: 'host', line: carols.HOST_LINES.encore[1], host: 'Ann' });
    expect(got.treats[0].amount).toBeGreaterThan(0);
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'collect' })).json().treats).toEqual([]);
    const caraMe = (await as(cara)('GET', '/api/snow/me')).json();
    expect(caraMe.carol_treats).toHaveLength(1);
    expect((await as(cara)('GET', '/api/snow/me')).json().carol_treats).toEqual([]);
    // a παρέα of three is treated more than one voice alone would be
    const [[pp]] = await pool.query('SELECT treat_s FROM snow_carol_parts WHERE group_id = ? AND part = ?', [parea, 'melody']);
    expect(pp.treat_s).toBeCloseTo(carols.treatSecs('encore', 5, 3));
  });

  it('a host who never answers: the door answers itself after a while', async () => {
    const r = (await as(cara)('POST', '/api/snow/carols', { action: 'start', host: `c:${annId}`, song: 'jingle', speed: 0, part: 'melody' })).json();
    const done = await play(cara, r.run);
    expect(done.group).toMatchObject({ status: 'sent', solo: true });
    await pool.query('UPDATE snow_carol_groups SET delivered_at = DATE_SUB(delivered_at, INTERVAL 2 HOUR), created_at = DATE_SUB(created_at, INTERVAL 2 HOUR) WHERE id = ?', [done.group.id]);
    const me = (await as(cara)('GET', '/api/snow/me')).json();
    expect(me.carol_treats.map((t) => t.group)).toEqual([done.group.id]);
    expect(me.carol_treats[0]).toMatchObject({ answer: 'encore', by: 'auto' });
    expect(me.carol_treats[0].line).toContain('Ann');
    // a παρέα nobody sent sings by itself once its time is up, with whoever came
    const p = (await as(dan)('POST', '/api/snow/carols', { action: 'start', host: `c:${annId}`, song: 'deck', speed: 0, part: 'second', mode: 'parea' })).json();
    await play(dan, p.run);
    await pool.query('UPDATE snow_carol_groups SET created_at = DATE_SUB(created_at, INTERVAL 31 MINUTE) WHERE id = ?', [p.run.group]);
    const inbox = (await as(ann)('GET', '/api/snow/carols')).json().inbox;
    expect(inbox.find((x) => x.id === p.run.group)).toMatchObject({ status: 'sent' });
    expect((await as(bob)('POST', '/api/snow/carols', { action: 'start', group: p.run.group, part: 'bass', speed: 0 })).statusCode).toBe(409); // too late to join
  });

  it('practice: any speed, any part, kept in snow_carol_runs, never paid or ranked', async () => {
    const before = (await as(dan)('GET', '/api/snow/me')).json().balance;
    const r = (await as(dan)('POST', '/api/snow/carols', { action: 'start', practice: true, song: 'kerkyra', speed: 4, part: 'triangle' })).json();
    expect(r.run.practice).toBe(true);
    expect(r.run.group).toBeNull();
    const done = await play(dan, r.run);
    expect(done.result).toMatchObject({ practice: true, grade: 'S' });
    expect(done.result.reward).toBeUndefined();
    expect(done.balance).toBeLessThan(before + 1e6); // production only, no treat
    const [[row]] = await pool.query("SELECT practice, part, reward, group_id FROM snow_carol_runs WHERE song = 'kerkyra'");
    expect(row).toMatchObject({ practice: 1, part: 'triangle', reward: 0, group_id: null });
    const board = (await as(dan)('GET', '/api/snow/carols')).json().board;
    expect(board.find((b) => b.me && b.best > 200)).toBeUndefined();
  });

  it('keeps every song in snow_carol_runs (parts, παρέες, left songs) and Admin > Snow shows them', async () => {
    await as(bob)('POST', '/api/snow/carols', { action: 'start', host: npcKey, song: 'silent', speed: 0, part: 'bass' });
    await as(bob)('POST', '/api/snow/carols', { action: 'start', host: npcKey, song: 'joy', speed: 0, part: 'melody' }); // left the first
    const [rows] = await pool.query(
      'SELECT r.* FROM snow_carol_runs r JOIN characters c ON c.id = r.character_id WHERE c.user_id = ? ORDER BY r.id', [bob.user.id]);
    expect(rows.map((x) => x.grade)).toEqual(['F', 'S', 'S', null]);
    expect(rows[2]).toMatchObject({ host: `c:${annId}`, song: 'thraki', part: 'melody', group_id: parea, practice: 0 });
    expect(rows[3]).toMatchObject({ song: 'silent', part: 'bass', ended_at: null });
    // the left song's part was freed
    const [[left]] = await pool.query("SELECT COUNT(*) AS n FROM snow_carol_parts p JOIN snow_carol_groups g ON g.id = p.group_id WHERE g.song = 'silent'");
    expect(left.n).toBe(0);

    const { buildSnowStats } = require('../services/snowStats');
    const stats = await buildSnowStats(pool, new Date(), { doors: [{ key: `c:${annId}`, name: 'Ann' }, { key: npcKey, name: 'Visible NPC' }] });
    const sec = stats.sections.find((x) => x.id === 'carols');
    const card = (id) => sec.cards.find((c) => c.id === id);
    expect(card('snow.carols.a.best')).toMatchObject({ name: 'Bob' });
    const parea2 = card('snow.carols.parea').items;
    expect(parea2.find((t) => t.label === 'Performances').sub).toMatch(/1 by a παρέα/);
    expect(parea2.find((t) => t.label === 'Practice songs').value).toBe('1');
    expect(card('snow.carols.parts').items.map((x) => x.label)).toEqual(expect.arrayContaining(['Μελωδία', 'Τρίγωνο', 'Μπάσο']));
  });
});
