// tests/snowRoute.test.js — /api/snow: gated on snow_enabled + a character,
// locked until the first golden flake, clicks capped by the server clock (a
// racing pair pays once), helpers produce while away (capped), golden cooldown,
// no overspending, hidden characters stay off the board.
const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser } = require('./setup/helpers');
const { setSetting } = require('../utils/settings');
const g = require('../services/snowGame');

process.env.SNOW_CACHE_MS = '0'; // no per-process identity/board caching: tests rewrite rows between calls
let pool, app, alice, ghost, nochar;
const call = (who, method, url, payload) => app.inject({ method, url, payload, headers: { cookie: who.cookie } });
const rewindMs = (u, col, secs) => pool.query(
  `UPDATE snow_game g JOIN characters c ON c.id = g.character_id SET g.${col} = g.${col} - ? WHERE c.user_id = ?`, [secs * 1000, u.user.id]);
const rewindGolden = (u, secs) => pool.query(
  'UPDATE snow_game g JOIN characters c ON c.id = g.character_id SET g.last_golden_at = NOW() - INTERVAL ? SECOND WHERE c.user_id = ?', [secs, u.user.id]);

beforeAll(async () => {
  pool = await setupTestDatabase();
  await truncateAll();
  await pool.query('DELETE FROM snow_game');
  app = buildTestApp(pool);
  await app.ready();
  [alice, ghost, nochar] = [await registerUser(app), await registerUser(app), await registerUser(app)];
  for (const [u, name, hidden] of [[alice, 'Alice', 0], [ghost, 'Ghost', 1]]) {
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, ?, 'Toreador', '{}', ?)", [u.user.id, name, hidden]);
  }
  await setSetting('snow_enabled', 'true');
});
afterAll(async () => { await setSetting('snow_enabled', 'false'); await app.close(); await teardownTestDatabase(); });

describe('snow game routes', () => {
  it('needs snow on and a character, and starts unlocked with the starter gift', async () => {
    expect((await call(nochar, 'GET', '/api/snow/me')).statusCode).toBe(403);
    await setSetting('snow_enabled', 'false');
    expect((await call(alice, 'GET', '/api/snow/me')).statusCode).toBe(403);
    await setSetting('snow_enabled', 'true');
    const me = (await call(alice, 'GET', '/api/snow/me')).json();
    expect(me).toMatchObject({ balance: g.STARTER_GIFT, total: g.STARTER_GIFT, tool: 0, unlocked: true, per_sec: 0, per_click: 1 }); // everyone plays (12-17)
    expect((await call(alice, 'GET', '/api/snow/me')).json().balance).toBe(g.STARTER_GIFT); // the gift comes once
  });

  it("after a death the new character plays the old save under the old name and clan", async () => {
    const pl = await registerUser(app);
    const [c1] = await pool.query("INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, 'Old One', 'Gangrel', '{}')", [pl.user.id]);
    await call(pl, 'POST', '/api/snow/golden');
    await pool.query('UPDATE snow_game SET balance = 500, total = 900 WHERE character_id = ?', [c1.insertId]);
    // retire it the way characterRetirement.js does, then make the new character
    await pool.query('UPDATE characters SET user_id = NULL, retired_user_id = ?, is_deceased = 1 WHERE id = ?', [pl.user.id, c1.insertId]);
    const clanTotal = async () => (await call(alice, 'GET', '/api/snow/court')).json().clans.find((c) => c.clan === 'Gangrel')?.total;
    expect(await clanTotal()).toBe(900); // waiting for the reroll: the frozen save still counts
    const [c2] = await pool.query("INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, 'New One', 'Nosferatu', '{}')", [pl.user.id]);
    const after = (await call(pl, 'GET', '/api/snow/me')).json();
    expect(after).toMatchObject({ unlocked: true, total: 900 }); // plays the old save
    expect(after.board.filter((b) => b.me).map((b) => b.name)).toEqual(['Old One']); // under the old name, once
    expect(after.board.some((b) => b.name === 'New One')).toBe(false);
    expect(await clanTotal()).toBe(900); // in the old clan, not counted twice
    expect((await pool.query('SELECT 1 FROM snow_game WHERE character_id = ?', [c2.insertId]))[0]).toHaveLength(0); // the new character owns no save
    // leave no trace: later tests count players and board rows
    await pool.query('DELETE FROM snow_game WHERE character_id IN (?, ?)', [c1.insertId, c2.insertId]);
    await pool.query('DELETE FROM snow_events WHERE character_id IN (?, ?)', [c1.insertId, c2.insertId]);
    await pool.query('DELETE FROM snow_activity WHERE character_id IN (?, ?)', [c1.insertId, c2.insertId]);
  });

  it('an admin with no character gets an unranked practice save that cannot gift', async () => {
    const admin = await registerUser(app);
    await pool.query("UPDATE users SET role='admin' WHERE id=?", [admin.user.id]);
    const login = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: admin.email, password: admin.password } });
    admin.cookie = login.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
    const me = (await call(admin, 'GET', '/api/snow/me')).json();
    expect(me).toMatchObject({ unlocked: true, hidden: true, practice: true });
    await call(admin, 'POST', '/api/snow/golden');
    const [[row]] = await pool.query('SELECT character_id FROM snow_game WHERE character_id = ?', [-admin.user.id]);
    expect(row).toBeTruthy();
    expect((await call(admin, 'POST', '/api/snow/gift', { to: 1, amount: 100 })).statusCode).toBe(403);
    const board = (await call(admin, 'GET', '/api/snow/me')).json().board;
    expect(board.some((b) => b.me)).toBe(false);
  });

  it("ΑΑΔΕ's cut (gift tax, will tax, piles left to it) lands in the balance of the admin named admin", async () => {
    const boss = await registerUser(app);
    await pool.query("UPDATE users SET role='admin' WHERE id=?", [boss.user.id]);
    g.ESPA.userId = boss.user.id; // ΕΣΠΑ is one user id
    const [d, e, f] = [await registerUser(app), await registerUser(app), await registerUser(app)];
    for (const [u, name] of [[d, 'Dora'], [e, 'Eli'], [f, 'Fotis']]) {
      await pool.query("INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, ?, 'Toreador', '{}')", [u.user.id, name]);
      await call(u, 'POST', '/api/snow/golden');
      await setRow(u, 'g.balance = 100000, g.total = 2e7'); // total 2e7 = Diablerie level 1
    }
    const aade = async () => Number((await pool.query('SELECT balance FROM snow_game WHERE character_id = ?', [-boss.user.id]))[0][0]?.balance || 0);
    const [[eli]] = await pool.query("SELECT id FROM characters WHERE name = 'Eli'");
    expect((await call(d, 'POST', '/api/snow/gift', { to: eli.id, amount: 5000 })).statusCode).toBe(200);
    expect(await aade()).toBe(500); // 10% of the gift
    const before = (await call(e, 'GET', '/api/snow/me')).json().balance;
    expect((await call(e, 'POST', '/api/snow/diablerie', { heir: 'aade' })).statusCode).toBe(200);
    expect(await aade()).toBeCloseTo(500 + Math.floor(before), -1); // the whole pile (production ticks a little)
    expect((await call(f, 'POST', '/api/snow/diablerie', {})).statusCode).toBe(200); // nobody: lost, not ΑΑΔΕ's
    expect(await aade()).toBeCloseTo(500 + Math.floor(before), -1);

    // leave no trace: later tests count players, board rows and events
    const [mine] = await pool.query('SELECT id FROM characters WHERE user_id IN (?, ?, ?)', [d.user.id, e.user.id, f.user.id]);
    const ids = [...mine.map((c) => c.id), -boss.user.id];
    for (const t of ['snow_game', 'snow_events', 'snow_activity']) await pool.query(`DELETE FROM ${t} WHERE character_id IN (?)`, [ids]);
    await pool.query('DELETE FROM snow_gifts WHERE from_char IN (?) OR to_char IN (?)', [ids, ids]);
    await pool.query('DELETE FROM characters WHERE id IN (?)', [mine.map((c) => c.id)]);
  });

  it('golden flakes no longer unlock anything; just after the unlock they are on cooldown', async () => {
    const caught = (await call(alice, 'POST', '/api/snow/golden')).json();
    expect(caught).toMatchObject({ unlocked: true, balance: g.STARTER_GIFT, golden: { kind: 'none' } });
  });

  it('caps clicks by the server clock and pays a racing pair once', async () => {
    const first = (await call(alice, 'POST', '/api/snow/click', { count: 1e9 })).json();
    expect(first.clicked).toBe(g.FIRST_CLICK_SECS * g.MAX_CPS);
    await rewindMs(alice, 'click_ms', 10);
    const [a, b] = await Promise.all([
      call(alice, 'POST', '/api/snow/click', { count: 1e9 }),
      call(alice, 'POST', '/api/snow/click', { count: 1e9 }),
    ]);
    const total = a.json().clicked + b.json().clicked;
    expect(total).toBeGreaterThanOrEqual(10 * g.MAX_CPS);
    expect(total).toBeLessThanOrEqual(10 * g.MAX_CPS + 2); // the second may claim the few ms in between
  });

  it('counts clicks and play time; admin stats name players but never hidden ones', async () => {
    const stats = async () => { const [[r]] = await pool.query('SELECT g.stats FROM snow_game g JOIN characters c ON c.id = g.character_id WHERE c.user_id = ?', [alice.user.id]); return JSON.parse(r.stats); };
    const before = await stats();
    await rewindMs(alice, 'click_ms', 2);
    const { clicked } = (await call(alice, 'POST', '/api/snow/click', { count: 5 })).json();
    const after = await stats();
    expect(after.clicks - (before.clicks || 0)).toBe(clicked);
    expect(after.play_s).toBeGreaterThan(before.play_s || 0); // the two requests were seconds apart
    // a gap over a minute is a walk away, not play
    await pool.query("UPDATE snow_game g JOIN characters c ON c.id = g.character_id SET g.stats = JSON_SET(g.stats, '$.seen_ms', ?) WHERE c.user_id = ?", [Date.now() - 600000, alice.user.id]);
    await call(alice, 'GET', '/api/snow/me');
    expect((await stats()).play_s).toBeCloseTo(after.play_s, 0);
    // every action is logged with a time, clicks are summed per hour
    const [[ch]] = await pool.query('SELECT id FROM characters WHERE user_id = ?', [alice.user.id]);
    const [evs] = await pool.query('SELECT kind, ref, at_utc FROM snow_events WHERE character_id = ? ORDER BY id', [ch.id]);
    expect(evs[0]).toMatchObject({ kind: 'unlock', ref: 'auto' });
    expect(evs.every((e) => e.at_utc)).toBe(true);
    const [[act]] = await pool.query('SELECT SUM(clicks) AS c, SUM(play_s) AS p FROM snow_activity WHERE character_id = ?', [ch.id]);
    expect(Number(act.c)).toBe(after.clicks);
    expect(Number(act.p)).toBe(Math.floor((await stats()).play_s));

    expect((await call(alice, 'GET', '/api/admin/snow/stats')).statusCode).toBe(403);
    const admin = await registerUser(app);
    await pool.query("UPDATE users SET role='admin' WHERE id=?", [admin.user.id]);
    const login = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: admin.email, password: admin.password } });
    admin.cookie = login.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
    await call(ghost, 'POST', '/api/snow/golden');
    const res = (await call(admin, 'GET', '/api/admin/snow/stats')).json();
    expect(res).toMatchObject({ enabled: true, season: g.seasonKey() });
    const text = JSON.stringify(res.sections);
    expect(text).toContain('Alice');
    expect(text).not.toContain('Ghost');
    // the live bar: Alice's moments show to others, never Ghost (hidden)
    await pool.query("INSERT INTO snow_events (season, character_id, kind, ref, at_utc) SELECT ?, id, 'tool', 'plow', UTC_TIMESTAMP(3) FROM characters WHERE user_id IN (?, ?)", [g.seasonKey(), alice.user.id, ghost.user.id]);
    const feed = (await call(admin, 'GET', '/api/snow/feed')).json().lines.join('\n');
    expect(feed).toContain("Alice is now driving the Prince's Plow");
    expect(feed).not.toContain('Ghost');
    const own = (await call(alice, 'GET', '/api/snow/feed')).json().lines.join('\n');
    expect(own).not.toContain("Alice is now driving"); // not your own moments
    // only active characters' names, anywhere: a dead Alice vanishes from the bar and the stats
    await pool.query('UPDATE characters SET is_deceased = 1 WHERE user_id = ?', [alice.user.id]);
    expect((await call(admin, 'GET', '/api/snow/feed')).json().lines.join('\n')).not.toContain('Alice');
    expect(JSON.stringify((await call(admin, 'GET', '/api/admin/snow/stats')).json().sections)).not.toContain('Alice');
    await pool.query('UPDATE characters SET is_deceased = 0 WHERE user_id = ?', [alice.user.id]);
    const firsts = res.sections.find((x) => x.id === 'firsts');
    expect(firsts.cards.find((c) => c.id === 'snow.f.unlock').name).toBe('Alice');
  });

  it('buys helpers at rising prices, never with snow it does not have', async () => {
    const before = (await call(alice, 'GET', '/api/snow/me')).json();
    const bought = (await call(alice, 'POST', '/api/snow/buy', { kind: 'helper', id: 'ghoul' })).json();
    expect(bought.helpers.find((h) => h.id === 'ghoul')).toMatchObject({ owned: 1, price: g.helperPrice('ghoul', 1) });
    expect(bought.balance).toBeCloseTo(before.balance - g.helperPrice('ghoul', 0), 0);
    const broke = await call(alice, 'POST', '/api/snow/buy', { kind: 'helper', id: 'elysium' });
    expect(broke.statusCode).toBe(409);
    expect((await call(alice, 'POST', '/api/snow/buy', { kind: 'helper', id: 'nope' })).statusCode).toBe(400);
  });

  it('helpers produce while away, capped at 8 hours', async () => {
    const before = (await call(alice, 'GET', '/api/snow/me')).json();
    // the click test above woke the Beast (helpers stopped 15 s): clear it before faking a day away
    await pool.query('UPDATE snow_game SET halt_until_ms = NULL, beast_until_ms = NULL');
    await rewindMs(alice, 'tick_ms', 24 * 3600);
    const me = (await call(alice, 'GET', '/api/snow/me')).json();
    expect(me.away.secs).toBe(g.OFFLINE_CAP_SECS);
    // on a double-snow day (24 and 31 Dec) the part of those 8 hours after midnight counts twice
    const now = Date.now();
    const today = g.eventDay(now) ? Math.min(g.OFFLINE_CAP_SECS, (now - g.athens(now).dayStart) / 1000) : 0;
    const paid = g.OFFLINE_CAP_SECS + today * (g.EVENT_MULT - 1);
    expect(me.balance - before.balance).toBeCloseTo(0.1 * paid * before.mult, 0); // achievements add %
  });

  it('buys 10 helpers at once for the summed price, and refuses other amounts', async () => {
    await pool.query('UPDATE snow_game g JOIN characters c ON c.id = g.character_id SET g.balance = 1e9 WHERE c.user_id = ?', [alice.user.id]);
    const before = (await call(alice, 'GET', '/api/snow/me')).json();
    const h = before.helpers.find((x) => x.id === 'ghoul');
    expect(h.prices[10]).toBe(g.helperPriceN('ghoul', h.owned, 10));
    const bought = (await call(alice, 'POST', '/api/snow/buy', { kind: 'helper', id: 'ghoul', count: 10 })).json();
    expect(bought.helpers.find((x) => x.id === 'ghoul').owned).toBe(h.owned + 10);
    expect(bought.balance).toBeCloseTo(before.balance - h.prices[10], 0);
    expect((await call(alice, 'POST', '/api/snow/buy', { kind: 'helper', id: 'ghoul', count: 7 })).statusCode).toBe(400);
    expect((await call(alice, 'POST', '/api/snow/buy', { kind: 'tool', count: 10 })).statusCode).toBe(400);
  });

  it('later golden flakes roll a buff or a lucky payout', async () => {
    await rewindGolden(alice, 60);
    const r = (await call(alice, 'POST', '/api/snow/golden')).json();
    expect(['lucky', 'frenzy', 'rush']).toContain(r.golden.kind);
    if (r.golden.kind !== 'lucky') expect(r.buff.kind).toBe(r.golden.kind);
  });

  it('keeps hidden characters off the board', async () => {
    await call(ghost, 'POST', '/api/snow/golden');
    const me = (await call(alice, 'GET', '/api/snow/me')).json();
    expect(me.board.map((x) => x.name)).toEqual(['Alice']);
    expect(me.my_rank).toBe(1);
    expect((await call(ghost, 'GET', '/api/snow/me')).json().my_rank).toBeNull();
  });

  it('flavor names: ghoul/retainer pools, visible Tremere only, first names', async () => {
    const [[a]] = await pool.query('SELECT id FROM characters WHERE user_id = ?', [alice.user.id]);
    await pool.query(
      "INSERT INTO retainers (character_id, name, tier, sheet) VALUES (?, 'Vana Kostaki', 1, '{\"isGhoul\":true}'), (?, 'Leo Blackmore', 1, '{}'), (?, 'Retainer (unnamed)', 1, '{}')",
      [a.id, a.id, a.id]
    );
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_hidden) VALUES (?, 'Secret Warlock', 'Tremere', '{}', 1)", [nochar.user.id]);
    await pool.query("UPDATE characters SET clan = 'Tremere' WHERE id = ?", [a.id]);
    const f = (await call(alice, 'GET', '/api/snow/flavor')).json();
    expect(f.ghouls).toEqual(['Vana']);
    expect(f.retainers).toEqual(['Leo']);
    expect(f.tremere).toContain('Alice');
    expect(f.tremere).not.toContain('Secret');
  });

  const setRow = (u, sql, params = []) => pool.query(
    `UPDATE snow_game g JOIN characters c ON c.id = g.character_id SET ${sql} WHERE c.user_id = ?`, [...params, u.user.id]);

  it('helper upgrades unlock at 10 owned and double the helper', async () => {
    await setRow(alice, "g.helpers = ?, g.balance = 1e6", [JSON.stringify({ ghoul: 10 })]);
    const me = (await call(alice, 'GET', '/api/snow/me')).json();
    expect(me.upgrades.map((u) => u.id)).toEqual(['ghoul:0']);
    const bought = (await call(alice, 'POST', '/api/snow/buy', { kind: 'upgrade', id: 'ghoul:0' })).json();
    expect(bought.helpers.find((h) => h.id === 'ghoul').mult).toBe(2);
    expect((await call(alice, 'POST', '/api/snow/buy', { kind: 'upgrade', id: 'ghoul:0' })).statusCode).toBe(409);
    expect((await call(alice, 'POST', '/api/snow/buy', { kind: 'upgrade', id: 'ghoul:1' })).statusCode).toBe(409);
  });

  it('a failed breach stops helpers; a covered one only counts', async () => {
    const failed = (await call(alice, 'POST', '/api/snow/breach', { ok: false })).json();
    expect(failed.halt_ms).toBeGreaterThan(25000);
    expect(failed.per_sec).toBe(0);
    expect(failed.fresh_achievements).toContain('breach_fail');
    await setRow(alice, 'g.halt_until_ms = NULL');
    expect((await call(alice, 'POST', '/api/snow/breach', { ok: true })).json().halt_ms).toBe(0);
  });

  it('red flakes share the golden cooldown', async () => {
    await rewindGolden(alice, 60);
    const r = (await call(alice, 'POST', '/api/snow/hunter')).json();
    expect(['win', 'loss']).toContain(r.hunter.kind);
    expect((await call(alice, 'POST', '/api/snow/hunter')).json().hunter.kind).toBe('none');
  });

  it('advent opens once a day, only in December', async () => {
    const first = await call(alice, 'POST', '/api/snow/advent');
    if (g.adventToday(Date.now())) {
      expect(first.json().present).toBeGreaterThanOrEqual(100);
      expect((await call(alice, 'POST', '/api/snow/advent')).statusCode).toBe(409);
    } else expect(first.statusCode).toBe(409);
  });

  it('gifts: capped, taxed, never on the board, never to hidden characters', async () => {
    const bob = await registerUser(app);
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, 'Bob', 'Brujah', '{}')", [bob.user.id]);
    await call(bob, 'POST', '/api/snow/golden');
    const players = (await call(alice, 'GET', '/api/snow/players')).json().players.map((p) => p.name);
    expect(players).toContain('Bob');
    expect(players).not.toContain('Ghost');
    const [[b]] = await pool.query("SELECT id FROM characters WHERE name = 'Bob'");
    const [[gh]] = await pool.query("SELECT id FROM characters WHERE name = 'Ghost'");
    await setRow(alice, 'g.balance = 100000');
    expect((await call(alice, 'POST', '/api/snow/gift', { to: b.id, amount: 50000 })).statusCode).toBe(409); // > 10%
    expect((await call(alice, 'POST', '/api/snow/gift', { to: gh.id, amount: 5000 })).statusCode).toBe(404);
    const sent = (await call(alice, 'POST', '/api/snow/gift', { to: b.id, amount: 5000 })).json();
    expect(sent.landed).toBe(4500);
    const bobMe = (await call(bob, 'GET', '/api/snow/me')).json();
    expect(bobMe.balance).toBeCloseTo(g.STARTER_GIFT + 4500, 0);
    expect(bobMe.total).toBeCloseTo(g.STARTER_GIFT, 0);
    expect(bobMe.gifts).toEqual([{ from: 'Alice', landed: 4500 }]); // shown once, with who sent it
    expect((await call(bob, 'GET', '/api/snow/me')).json().gifts).toEqual([]);
    expect((await call(alice, 'POST', '/api/snow/gift', { to: b.id, amount: 100 })).statusCode).toBe(429);

    // a secret admirer: the snow lands, the sender is never named
    const cara = await registerUser(app);
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, 'Cara', 'Toreador', '{}')", [cara.user.id]);
    await call(cara, 'POST', '/api/snow/golden');
    await setRow(cara, 'g.balance = 100000');
    expect((await call(cara, 'POST', '/api/snow/gift', { to: b.id, amount: 1000, secret: true, note: '  Happy Christmas  ' })).statusCode).toBe(200);
    expect((await call(bob, 'GET', '/api/snow/me')).json().gifts).toEqual([{ from: null, landed: 900, note: 'Happy Christmas' }]); // comment trimmed, still anonymous
    // ...and the news bar never says "Cara sent someone snow" (the timing would give her away)
    const feed = (await call(bob, 'GET', '/api/snow/feed')).json().lines.join('\n');
    expect(feed).not.toMatch(/Cara sent|Cara earned/);
  });

  it('Θύμιος (the ST Kikos admin) sends and receives gifts; other admins do neither', async () => {
    const kikos = await registerUser(app);
    await pool.query("UPDATE users SET display_name = ?, role = 'admin' WHERE id = ?", [g.THYMIOS.st, kikos.user.id]);
    require('../utils/tokenVersion').clearTokenVersionCache(); // the role is read live, through a short cache
    await call(kikos, 'POST', '/api/snow/golden');
    const dan = await registerUser(app);
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, 'Dan', 'Ventrue', '{}')", [dan.user.id]);
    await call(dan, 'POST', '/api/snow/golden');
    await setRow(dan, 'g.balance = 100000');
    expect((await call(dan, 'GET', '/api/snow/players')).json().players.map((p) => Number(p.id))).toContain(g.THYMIOS.id);
    expect((await call(dan, 'POST', '/api/snow/gift', { to: g.THYMIOS.id, amount: 5000 })).statusCode).toBe(200);
    expect((await call(kikos, 'GET', '/api/snow/me')).json().gifts).toEqual([{ from: 'Dan', landed: 4500 }]);
    await pool.query('UPDATE snow_game SET balance = 100000 WHERE character_id = ?', [g.THYMIOS.id]);
    const [[d]] = await pool.query("SELECT id FROM characters WHERE name = 'Dan'");
    expect((await call(kikos, 'POST', '/api/snow/gift', { to: d.id, amount: 5000 })).statusCode).toBe(200);
    expect((await call(dan, 'GET', '/api/snow/me')).json().gifts).toEqual([{ from: g.THYMIOS.name, landed: 4500 }]);
    expect((await call(dan, 'POST', '/api/snow/gift', { to: -12345, amount: 5000 })).statusCode).toBe(400); // any other negative id: an admin's practice row
    await pool.query('DELETE FROM snow_gifts WHERE from_char IN (?, ?) OR to_char IN (?, ?)', [d.id, g.THYMIOS.id, d.id, g.THYMIOS.id]);
    await pool.query('DELETE FROM snow_game WHERE character_id IN (?, ?)', [d.id, g.THYMIOS.id]);
    await pool.query('DELETE FROM characters WHERE id = ?', [d.id]); // the tests after this count the clans and the board
  });

  it('Diablerie resets the run for levels and keeps the board total', async () => {
    expect((await call(alice, 'POST', '/api/snow/diablerie')).statusCode).toBe(409);
    await setRow(alice, 'g.total = 8e7'); // cube root: 8e7 / 1e7 = 8 -> level 2
    const d = (await call(alice, 'POST', '/api/snow/diablerie')).json();
    expect(d).toMatchObject({ prestige: 2, blood: 2, balance: 0, tool: 0 });
    expect(d.total).toBeGreaterThanOrEqual(8e7);
    expect(d.mult).toBeGreaterThan(1.06);
    expect(d.prestige_need).toBe(27e7);
    expect(d.prestige_after).toBe(27e7);
  });

  it('a Diablerie can leave the snow you hold to an heir in a will', async () => {
    const mk = async (name) => {
      const u = await registerUser(app);
      await pool.query("INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, ?, 'Brujah', '{}')", [u.user.id, name]);
      await call(u, 'POST', '/api/snow/golden');
      const [[c]] = await pool.query('SELECT id FROM characters WHERE name = ?', [name]);
      return { u, id: c.id };
    };
    const dora = await mk('Dora');
    const eve = await mk('Eve');
    await setRow(dora.u, 'g.total = 8e7, g.balance = 100000');
    expect((await call(dora.u, 'POST', '/api/snow/diablerie', { heir: dora.id })).statusCode).toBe(400); // not yourself
    expect((await call(dora.u, 'POST', '/api/snow/diablerie', { heir: 999999 })).statusCode).toBe(404);
    expect((await call(dora.u, 'GET', '/api/snow/me')).json()).toMatchObject({ prestige: 0, balance: 100000 }); // the failed will changed nothing
    const d = (await call(dora.u, 'POST', '/api/snow/diablerie', { heir: eve.id })).json();
    expect(d).toMatchObject({ prestige: 2, balance: 0, will: 90000 }); // ΑΑΔΕ keeps 10%, no 10% cap
    const eveMe = (await call(eve.u, 'GET', '/api/snow/me')).json();
    expect(eveMe.balance).toBeCloseTo(g.STARTER_GIFT + 90000, 0);
    expect(eveMe.total).toBeCloseTo(g.STARTER_GIFT, 0); // never on the board
    expect(eveMe.gifts).toEqual([{ from: 'Dora', landed: 90000, will: true }]);
    // without an heir the snow is simply lost, as before
    await setRow(dora.u, 'g.total = 1e10, g.balance = 5000');
    expect((await call(dora.u, 'POST', '/api/snow/diablerie')).json().balance).toBe(0);
    expect((await call(eve.u, 'GET', '/api/snow/me')).json().balance).toBeCloseTo(g.STARTER_GIFT + 90000, 0);
    // "ΑΑΔΕ": the same loss, logged as its own event, nobody is paid
    await setRow(dora.u, 'g.total = 1e12, g.balance = 7000');
    expect((await call(dora.u, 'POST', '/api/snow/diablerie', { heir: 'aade' })).json().balance).toBe(0);
    const [[ev]] = await pool.query("SELECT amount FROM snow_events WHERE kind = 'will' AND ref = 'aade'");
    expect(Number(ev.amount)).toBe(7000);
    expect((await call(eve.u, 'GET', '/api/snow/me')).json().balance).toBeCloseTo(g.STARTER_GIFT + 90000, 0);
  });

  it('Blood Bond: perks cost Diablerie levels, need their parent, and change the next run', async () => {
    expect((await call(alice, 'POST', '/api/snow/perk', { id: 'spade_start' })).statusCode).toBe(409); // 2 blood, costs 3
    await setRow(alice, 'g.blood = 40');
    expect((await call(alice, 'POST', '/api/snow/perk', { id: 'shovel_start' })).statusCode).toBe(409); // needs spade_start
    const a = (await call(alice, 'POST', '/api/snow/perk', { id: 'spade_start' })).json();
    expect(a).toMatchObject({ blood: 37, tool: 1 });
    expect(a.perks.find((x) => x.id === 'spade_start').owned).toBe(true);
    expect((await call(alice, 'POST', '/api/snow/perk', { id: 'spade_start' })).statusCode).toBe(409); // once
    const b = (await call(alice, 'POST', '/api/snow/perk', { id: 'keep_helpers' })).json();
    expect(b.blood).toBe(12);
    // next Diablerie: starts with the spade and keeps 5% of the helpers
    await setRow(alice, `g.total = 64e7, g.helpers = '{"ghoul":40}'`);
    const d = (await call(alice, 'POST', '/api/snow/diablerie')).json();
    expect(d).toMatchObject({ prestige: 4, blood: 14, tool: 1 });
    expect(d.helpers.find((h) => h.id === 'ghoul').owned).toBe(2);
    expect((await call(alice, 'POST', '/api/snow/perk', { id: 'nope' })).statusCode).toBe(400);
    // a repeat perk can be bought again, each rank double the last
    await setRow(alice, 'g.blood = 3000');
    const r1 = (await call(alice, 'POST', '/api/snow/perk', { id: 'deep_blood' })).json();
    expect(r1.blood).toBe(2000);
    expect(r1.perks.find((x) => x.id === 'deep_blood')).toMatchObject({ rank: 1, cost: 2000 });
    expect((await call(alice, 'POST', '/api/snow/perk', { id: 'deep_blood' })).json().blood).toBe(0);
    expect((await call(alice, 'POST', '/api/snow/perk', { id: 'deep_blood' })).statusCode).toBe(409); // 4000 blood now
  });

  it('quintillions and beyond: huge totals save, settle and Diablerie without overflow', async () => {
    await setRow(alice, 'g.total = 1e40, g.balance = 3e39');
    const me = (await call(alice, 'GET', '/api/snow/me')).json();
    expect(me.balance).toBeGreaterThan(2.9e39);
    const d = (await call(alice, 'POST', '/api/snow/diablerie')).json();
    expect(d.prestige).toBe(g.prestigeFor(1e40));
    expect(d.prestige).toBe(1e11); // cbrt(1e40 / 1e7)
    expect(Number.isFinite(d.mult)).toBe(true);
  });

  it('the court: clan totals without hidden characters', async () => {
    const c = (await call(alice, 'GET', '/api/snow/court')).json();
    expect(c.clans.map((x) => x.clan)).toEqual(expect.arrayContaining(['Tremere', 'Brujah']));
    expect(c.champions).toEqual([]);
  });
});

describe('snow extras', () => {
  it('secret badges stay masked until earned and only feed the Diablerie bonus', async () => {
    const me = (await call(alice, 'GET', '/api/snow/me')).json();
    const secrets = me.achievements.filter((a) => a.secret);
    expect(secrets.length).toBe(g.SECRET_IDS.size - g.EVENT_BADGE_IDS.size); // event badges are not even listed as ???
    // the 8-hour away test above earned long_sleep; the rest stay masked
    expect(secrets.find((a) => a.id === 'long_sleep')).toMatchObject({ earned: true, name: 'Ύπνος του Δικαίου' });
    for (const a of secrets.filter((x) => !x.earned)) {
      expect(a).toEqual({ id: expect.stringMatching(/^secret-\d+$/), secret: true, name: '???', desc: 'A secret badge.', earned: false });
    }
    expect(JSON.stringify(me)).not.toMatch(/night_owl|claws_only|kotes_13|carol_perfect|ski_beat/); // not even the ids
    expect(me.blood_bonus).toBeCloseTo(g.PRESTIGE_BONUS * (me.prestige + secrets.filter((a) => a.earned).length));
  });

  it('gossip opt-out: validated, saved, and the name leaves the gossip', async () => {
    expect((await call(alice, 'POST', '/api/snow/settings', { no_gossip: 'yes' })).statusCode).toBe(400);
    expect((await call(alice, 'POST', '/api/snow/settings', { no_gossip: true })).json().no_gossip).toBe(true);
    const viewer = await registerUser(app);
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, 'Viewer', 'Brujah', '{}')", [viewer.user.id]);
    await call(viewer, 'GET', '/api/snow/me');
    const { GOSSIP } = require('../services/snowFeed');
    const gossipy = (l) => GOSSIP.some((t) => { const [pre] = t.split('{a}'); return pre && l.startsWith(pre.slice(0, 12)); });
    for (let i = 0; i < 15; i++) {
      const lines = (await call(viewer, 'GET', '/api/snow/feed')).json().lines || [];
      expect(lines.filter(gossipy).some((l) => l.includes('Alice'))).toBe(false);
    }
    expect((await call(alice, 'POST', '/api/snow/settings', { no_gossip: false })).json().no_gossip).toBe(false);
  });

  it("a finished season's podium shows on the champion badge and the court", async () => {
    const [[c]] = await pool.query('SELECT c.id FROM characters c WHERE c.user_id = ?', [alice.user.id]);
    await pool.query("INSERT INTO snow_game (season, character_id, total, balance) VALUES ('2020', ?, 5000, 0)", [c.id]);
    expect((await call(alice, 'GET', `/api/snow/champion/${c.id}`)).json().podiums).toEqual([{ season: '2020', rank: 1 }]);
    expect((await call(alice, 'GET', '/api/snow/court')).json().champions[0]).toMatchObject({ season: '2020' });
    await pool.query("DELETE FROM snow_game WHERE season = '2020'");
  });
});

describe('live events and the city goal', () => {
  let admin;
  beforeAll(async () => {
    admin = await registerUser(app);
    await pool.query("UPDATE users SET role = 'admin' WHERE id = ?", [admin.user.id]);
    const login = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: admin.email, password: admin.password } });
    admin.cookie = login.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
  });
  afterAll(async () => { await setSetting('snow_live', ''); await setSetting('snow_goal', ''); });

  it('only admins start events; bad input is refused', async () => {
    expect((await call(alice, 'POST', '/api/admin/snow/live', { kind: 'storm', minutes: 5 })).statusCode).toBe(403);
    expect((await call(admin, 'POST', '/api/admin/snow/live', { kind: 'nuke', minutes: 5 })).statusCode).toBe(400);
    expect((await call(admin, 'POST', '/api/admin/snow/live', { kind: 'storm', minutes: 999 })).statusCode).toBe(400);
  });

  it('goblins: caught only during the hunt, spaced out, and capped', async () => {
    expect((await call(alice, 'POST', '/api/snow/goblin')).json().goblin.kind).toBe('none');
    const r = await call(admin, 'POST', '/api/admin/snow/live', { kind: 'goblins', minutes: 10 });
    expect(r.json().live).toMatchObject({ kind: 'goblins' });
    expect((await call(alice, 'GET', '/api/snow/me')).json().live).toMatchObject({ kind: 'goblins' });
    const first = (await call(alice, 'POST', '/api/snow/goblin')).json().goblin;
    expect(first.kind).toBe('caught');
    expect((await call(alice, 'POST', '/api/snow/goblin')).json().goblin.kind).toBe('none'); // too soon
    await pool.query("UPDATE snow_game g JOIN characters c ON c.id = g.character_id SET g.stats = JSON_SET(g.stats, '$.gob_n', ?, '$.gob_ms', 0) WHERE c.user_id = ?", [g.GOBLIN_CAP, alice.user.id]);
    expect((await call(alice, 'POST', '/api/snow/goblin')).json().goblin.kind).toBe('none'); // capped
    await call(admin, 'POST', '/api/admin/snow/live', { kind: null });
    expect((await call(alice, 'GET', '/api/snow/me')).json().live).toBeNull();
  });

  it('golden rain shortens the golden cooldown', async () => {
    await call(admin, 'POST', '/api/admin/snow/live', { kind: 'golden_rain', minutes: 5 });
    await pool.query('UPDATE snow_game SET buff = NULL, buff_until_ms = NULL');
    for (let i = 0; i < 6; i++) { // never a buff in the rain, only small Δώρα
      await rewindGolden(alice, g.RAIN_COOLDOWN_SECS + 1);
      const r = (await call(alice, 'POST', '/api/snow/golden')).json();
      expect(r.golden.kind).toBe('lucky');
      expect(r.buff).toBeNull();
    }
    await call(admin, 'POST', '/api/admin/snow/live', { kind: null });
    await rewindGolden(alice, g.RAIN_COOLDOWN_SECS + 1);
    expect((await call(alice, 'POST', '/api/snow/golden')).json().golden.kind).toBe('none');
  });

  it('city goal: validated, counts active players, claimed once', async () => {
    expect((await call(admin, 'POST', '/api/admin/snow/goal', { title: 'x', target: -1, reward_min: 10, hours: 2 })).statusCode).toBe(400);
    expect((await call(admin, 'POST', '/api/admin/snow/goal', { title: 'x', target: 10, reward_min: 10, hours: 24 * 400 })).statusCode).toBe(400);
    expect((await call(admin, 'POST', '/api/admin/snow/goal', { title: 'Καθαρό Σύνταγμα', target: 1e40, reward_min: 10, hours: 2 })).statusCode).toBe(400);
    await pool.query('DELETE FROM snow_activity'); // earlier tests cleared snow this same hour
    expect((await call(admin, 'POST', '/api/admin/snow/goal', { title: 'Καθαρό Σύνταγμα', target: 1, reward_min: 10, hours: 2 })).statusCode).toBe(200);
    expect((await call(alice, 'POST', '/api/snow/goal/claim')).statusCode).toBe(409); // nothing cleared since it started
    const hour = new Date(Math.floor(Date.now() / 3600e3) * 3600e3).toISOString().slice(0, 19).replace('T', ' ');
    for (const u of [ghost, alice]) { // a hidden player's snow never counts
      await pool.query(
        'INSERT INTO snow_activity (season, character_id, hour_utc, snow) SELECT ?, id, ?, 5 FROM characters WHERE user_id = ?',
        [g.seasonKey(), hour, u.user.id]);
      if (u === ghost) expect((await call(alice, 'GET', '/api/snow/feed')).json().goal.progress).toBe(0);
    }
    const feed = (await call(alice, 'GET', '/api/snow/feed')).json();
    expect(feed.goal).toMatchObject({ title: 'Καθαρό Σύνταγμα', done: true, claimed: false });
    const before = (await call(alice, 'GET', '/api/snow/me')).json();
    const r = await call(alice, 'POST', '/api/snow/goal/claim');
    expect(r.statusCode).toBe(200);
    expect(r.json().total).toBe(before.total); // spendable, never on the board
    expect((await call(alice, 'POST', '/api/snow/goal/claim')).statusCode).toBe(409);
    expect((await call(alice, 'GET', '/api/snow/feed')).json().goal.claimed).toBe(true);
  });
});

describe("the Helpers' strike", () => {
  let admin;
  const HOUR = 3600e3;
  const strikeAt = (open, from, until) => setSetting('snow_strike', JSON.stringify({ id: 'strike-t', open_ms: Date.now() + open * HOUR, from_ms: Date.now() + from * HOUR, until_ms: Date.now() + until * HOUR }));
  beforeAll(async () => {
    admin = await registerUser(app);
    await pool.query("UPDATE users SET role = 'admin' WHERE id = ?", [admin.user.id]);
    const login = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: admin.email, password: admin.password } });
    admin.cookie = login.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
    await call(alice, 'POST', '/api/snow/golden'); // unlocked, and Alice owns helpers below
    await pool.query("UPDATE snow_game g JOIN characters c ON c.id = g.character_id SET g.balance = 10000, g.helpers = '{\"thinblood\":10}', g.buff = NULL, g.buff_until_ms = NULL, g.halt_until_ms = NULL, g.tick_ms = ? WHERE c.user_id = ?", [Date.now(), alice.user.id]);
  });
  afterAll(async () => { await setSetting('snow_strike', ''); });

  it('only admins set it, and the times must make sense', async () => {
    const t = Date.now();
    expect((await call(alice, 'POST', '/api/admin/snow/strike', { open_ms: t, from_ms: t + 1000, until_ms: t + 2000 })).statusCode).toBe(403);
    expect((await call(admin, 'POST', '/api/admin/snow/strike', { open_ms: t, from_ms: t - 1, until_ms: t + 2000 })).statusCode).toBe(400);
    expect((await call(admin, 'POST', '/api/admin/snow/strike', { open_ms: t, from_ms: t + 1000, until_ms: t + 3 * 24 * HOUR })).statusCode).toBe(400);
    expect((await call(admin, 'POST', '/api/admin/snow/strike', { open_ms: t - HOUR, from_ms: t + HOUR, until_ms: t + 2 * HOUR })).statusCode).toBe(200);
    expect((await call(alice, 'GET', '/api/snow/me')).json().strike).toMatchObject({ phase: 'open', joined: false });
    await setSetting('snow_strike', '');
  });

  it('nothing shows before the union opens; dues come off the balance, once', async () => {
    await strikeAt(1, 2, 3);
    expect((await call(alice, 'GET', '/api/snow/me')).json().strike).toBeNull();
    expect((await call(alice, 'POST', '/api/snow/strike/join')).statusCode).toBe(409);
    await strikeAt(-1, 2, 3);
    const before = (await call(alice, 'GET', '/api/snow/me')).json();
    const r = await call(alice, 'POST', '/api/snow/strike/join');
    expect(r.statusCode).toBe(200);
    expect(r.json().strike).toMatchObject({ joined: true });
    expect(r.json().strike.paid).toBeGreaterThanOrEqual(Math.floor(before.balance * 0.1)); // 10% of the balance, plus what the helpers made since
    expect(r.json().balance + r.json().strike.paid).toBeGreaterThanOrEqual(before.balance); // production only adds: the dues are what came off
    expect(r.json().total).toBeGreaterThanOrEqual(before.total); // balance only: the board total never drops
    expect((await call(alice, 'POST', '/api/snow/strike/join')).statusCode).toBe(409);
    expect((await call(alice, 'POST', '/api/snow/strike/claim')).statusCode).toBe(409); // not over
    expect((await call(admin, 'POST', '/api/snow/strike/join')).statusCode).toBe(403);
  });

  it('during it the helpers pay the tier, and the members take their refund after, once', async () => {
    await strikeAt(-3, -1, 1);
    await call(alice, 'POST', '/api/snow/click', { count: 0 }); // settle into the strike
    const me = (await call(alice, 'GET', '/api/snow/me')).json();
    expect(me.strike.phase).toBe('on');
    expect((await call(alice, 'POST', '/api/snow/strike/join')).statusCode).toBe(409); // closed
    await strikeAt(-5, -3, -1);
    const over = (await call(alice, 'GET', '/api/snow/me')).json();
    expect(over.strike).toMatchObject({ phase: 'over', joined: true, claimed: false });
    expect(over.per_sec).toBeGreaterThan(0);
    expect(me.per_sec).toBeCloseTo(me.strike.pay * over.per_sec, 6); // the same helpers, paid the tier's share while it lasted
    const claim = await call(alice, 'POST', '/api/snow/strike/claim');
    expect(claim.statusCode).toBe(200);
    expect(claim.json().reward).toBe(Math.floor(over.strike.paid * (1 + over.strike.share)));
    expect(claim.json().strike).toBeNull(); // nothing left to show
    expect((await call(alice, 'POST', '/api/snow/strike/claim')).statusCode).toBe(409);
  });
});

describe('The Haven (the weekend house)', () => {
  const e = require('../services/snowElysium');
  const strikeAt = (open, from, until, close) => setSetting('snow_strike', JSON.stringify({
    id: 'strike-e', open_ms: Date.now() + open * 3600e3, from_ms: Date.now() + from * 3600e3, until_ms: Date.now() + until * 3600e3,
    ...(close == null ? {} : { close_ms: Date.now() + close * 3600e3 }) }));
  const bank = (amount) => pool.query(
    "UPDATE snow_game g JOIN characters c ON c.id = g.character_id SET g.balance = ?, g.total = ?, g.helpers = '{}', g.buff = NULL, g.buff_until_ms = NULL, g.halt_until_ms = NULL, g.stats = JSON_REMOVE(g.stats, '$.ely') WHERE c.user_id = ?",
    [amount, amount, alice.user.id]);
  const rewind = (hours) => pool.query(
    "UPDATE snow_game g JOIN characters c ON c.id = g.character_id SET g.stats = JSON_SET(g.stats, '$.ely.at', JSON_EXTRACT(g.stats, '$.ely.at') - ?) WHERE c.user_id = ?", [hours * 3600e3, alice.user.id]);
  const act = (body) => call(alice, 'POST', '/api/snow/ely', body);
  let admin;
  beforeAll(async () => {
    admin = await registerUser(app);
    await pool.query("UPDATE users SET role = 'admin' WHERE id = ?", [admin.user.id]);
    const login = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: admin.email, password: admin.password } });
    admin.cookie = login.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
  });
  afterAll(async () => { await setSetting('snow_strike', ''); });

  it('stays secret until the union opens, and the admin sets a close after the strike', async () => {
    await strikeAt(1, 2, 3);
    expect((await call(alice, 'GET', '/api/snow/ely')).statusCode).toBe(404);
    expect((await call(alice, 'GET', '/api/snow/me')).json().ely).toBeUndefined();
    const t = Date.now();
    expect((await call(admin, 'POST', '/api/admin/snow/strike', { open_ms: t, from_ms: t + 1000, until_ms: t + 2000, close_ms: t + 1500 })).statusCode).toBe(400);
  });

  it('found, hire, refuse a vampire beside a werewolf, build, collect, Haven and flaws: all against the balance', async () => {
    await strikeAt(-1, 20, 29, 40);
    await bank(1000000);
    expect((await call(alice, 'GET', '/api/snow/me')).json().ely).toEqual({ open: true });
    expect((await act({ action: 'admit', id: 'elf' })).statusCode).toBe(409); // no house yet
    const f = await act({ action: 'found' }); // no size to pick: 5% of the balance, grown by the Haven rating
    expect(f.statusCode).toBe(200);
    expect(f.json().ely.house).toMatchObject({ S: 50000, haven: { lvl: 1 } });
    expect(f.json().ely.house.rooms.map((r) => r.type)).toEqual(['dorm', 'hatch']);
    expect(f.json().balance).toBe(1000000); // founding costs nothing by itself
    const cat = (await call(alice, 'GET', '/api/snow/ely')).json();
    expect(cat.types.watchmen.merit).toBe(true);
    expect(cat.strike.pay).toBeGreaterThanOrEqual(0.5); // an empty union still leaves every Haven at the floor
    expect(cat.creatures.find((c) => c.id === 'athena')).toMatchObject({ rank: expect.any(String), dots: { phys: expect.any(Number), soc: expect.any(Number), men: 5 } });
    const a = await act({ action: 'admit', id: 'werewolf' });
    expect(a.statusCode).toBe(200);
    const fee = e.feeOf({ S: 50000 }, 'werewolf', false);
    expect(a.json().balance).toBeCloseTo(1000000 - fee, -1);
    expect(a.json().result.cost).toBe(fee);
    expect(a.json().total).toBeGreaterThanOrEqual(1000000); // fees never come off the board
    const v = await act({ action: 'admit', id: 'vrykolakas' });
    expect(v.statusCode).toBe(409);
    expect(v.json().error).toMatch(/Λυκάνθρωπος/);
    expect((await act({ action: 'admit', id: 'minotaur' })).statusCode).toBe(200);
    expect((await act({ action: 'evict', id: 'minotaur' })).statusCode).toBe(409); // bound
    expect((await act({ action: 'assign', id: 'werewolf', room: null })).statusCode).toBe(200);
    expect((await act({ action: 'build', type: 'dorm', f: 1, x: 0 })).statusCode).toBe(200);
    expect((await act({ action: 'build', type: 'dorm', f: 7, x: 0 })).json().error).toMatch(/Haven/);
    expect((await act({ action: 'build', type: 'nope', f: 1, x: 2 })).statusCode).toBe(409);
    expect((await act({ action: 'haven' })).json().error).toMatch(/ένοικους/);
    expect((await act({ action: 'bogus' })).statusCode).toBe(400);
    // a flaw pays now, counted as cleared snow; buying it off costs half as much again
    const before = (await call(alice, 'GET', '/api/snow/me')).json();
    const fl = await act({ action: 'flaw', flaw: 'creepy', take: true });
    expect(fl.statusCode).toBe(200);
    expect(fl.json().balance).toBeCloseTo(before.balance + 600, -1);
    expect(fl.json().total).toBeCloseTo(before.total + 600, -1);
    expect((await act({ action: 'flaw', flaw: 'creepy', take: false })).json().balance).toBeCloseTo(before.balance - 300, -1);
    // three hours pass: the hatch fills with snow (no power, no fuel); a tap pays it to the balance
    await rewind(3);
    const house = (await call(alice, 'GET', '/api/snow/ely')).json().house;
    const hatch = house.rooms.find((r) => r.type === 'hatch');
    expect(hatch.stock).toBeGreaterThan(0);
    const c = await act({ action: 'collect', room: hatch.id });
    expect(c.statusCode).toBe(200);
    expect(c.json().result.snow).toBeGreaterThan(0);
    expect((await act({ action: 'found' })).statusCode).toBe(409); // one house
    const [kinds] = await pool.query("SELECT kind FROM snow_events WHERE kind LIKE 'ely%' ORDER BY id");
    expect(kinds.map((r) => r.kind)).toEqual(expect.arrayContaining(['ely_found', 'ely_in', 'ely_build', 'ely_flaw']));
    expect(kinds.map((r) => r.kind)).not.toContain('ely_collect'); // taps aren't logged
    expect(kinds.map((r) => r.kind)).toEqual(expect.arrayContaining(['ely_buyoff', 'ely_move']));
    const [[row]] = await pool.query("SELECT JSON_EXTRACT(g.stats, '$.ely.ev') AS ev FROM snow_game g JOIN characters c ON c.id = g.character_id WHERE c.user_id = ?", [alice.user.id]);
    expect(row.ev).toBeNull(); // moments go to snow_events, never into the save
    // Admin > Snow: the Haven's sections come right after Mike's Casino, admins only
    const st = await call(admin, 'GET', '/api/admin/snow/stats');
    expect(st.statusCode).toBe(200);
    const ids = st.json().sections.map((s) => s.id);
    expect(ids).toContain('haven');
    if (ids.includes('casino')) expect(ids.indexOf('haven')).toBe(ids.indexOf('casino') + 1);
    const cards = st.json().sections.flatMap((s) => s.cards.map((c) => c.id));
    expect(cards).toEqual(expect.arrayContaining(['snow.h.spent', 'snow.h.f.found', 'snow.h.f.in', 'snow.h.a.spender']));
    expect((await call(alice, 'GET', '/api/admin/snow/stats')).statusCode).toBe(403);
  });

  it('after the close the house stops, stays visible, and takes no more actions', async () => {
    await strikeAt(-5, -4, -3, -1);
    const r = await call(alice, 'GET', '/api/snow/ely');
    expect(r.statusCode).toBe(200);
    expect(r.json().open).toBe(false);
    expect((await call(alice, 'GET', '/api/snow/me')).json().ely).toEqual({ open: false });
    expect((await act({ action: 'admit', id: 'elf' })).statusCode).toBe(404);
  });
});

describe('admin snow never counts', () => {
  it("an admin's own character plays unranked, off every total, and cannot gift", async () => {
    const st = await registerUser(app);
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, 'Storyteller', 'Ventrue', '{}')", [st.user.id]);
    await pool.query("UPDATE users SET role = 'admin' WHERE id = ?", [st.user.id]);
    const login = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: st.email, password: st.password } });
    st.cookie = login.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
    await call(st, 'GET', '/api/snow/me');
    await pool.query('UPDATE snow_game g JOIN characters c ON c.id = g.character_id SET g.total = 1e30, g.balance = 1e30, g.last_golden_at = NOW() WHERE c.user_id = ?', [st.user.id]);
    const me = (await call(st, 'GET', '/api/snow/me')).json();
    expect(me.my_rank).toBeNull();
    expect(me.board.map((b) => b.name)).not.toContain('Storyteller');
    const court = (await call(alice, 'GET', '/api/snow/court')).json();
    expect(court.clans.map((c) => c.clan)).not.toContain('Ventrue');
    const [[a]] = await pool.query('SELECT c.id FROM characters c WHERE c.user_id = ?', [alice.user.id]);
    expect((await call(st, 'POST', '/api/snow/gift', { to: a.id, amount: 1000 })).statusCode).toBe(403);
    const feed = (await call(alice, 'GET', '/api/snow/feed')).json();
    expect((feed.lines || []).join(' ')).not.toContain('Storyteller');
  });
});

describe('flavor names', () => {
  it('keeps Greek names, drops test sheets', async () => {
    const eu = await registerUser(app);
    await pool.query("INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, 'Ευδοξία Παπαδάκη', 'Tremere', '{}')", [eu.user.id]);
    await pool.query("INSERT INTO npcs (name, clan) VALUES ('test', 'Tremere')");
    const f = (await call(alice, 'GET', '/api/snow/flavor')).json();
    expect(f.tremere).toContain('Ευδοξία');
    expect(f.tremere).not.toContain('test');
  });
});

