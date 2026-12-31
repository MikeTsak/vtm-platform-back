// tests/userErasureSweep.test.js — after a GDPR erasure (services/userErasure.js)
// nothing the person wrote or showed is ever served again to a player, a court
// user or a visitor: the whole app is built and EVERY GET route is called, with
// every id that belongs to the erased person, and no response may carry their
// text, images, real name or email. The character name may appear only in the
// court hierarchy (and the Harpy's boon ledger) and in chat, where the character
// stays in play (user 12-22). Admins still reach every original.
//
// Positive control: a second player, not erased, gets the very same rows with
// their own marker, and the same sweep must find each of them. A surface the
// sweep can't reach for the control proves nothing for the erased player.
const { setupTestDatabase, truncateAll } = require('./setup/testDb');
const { registerUser, extractSessionCookie } = require('./setup/helpers');
const { seasonKey } = require('../services/snowGame');
const { REMOVED } = require('../services/userErasure');
const { setSetting } = require('../utils/settings');
const { buildApp } = require('../app');

const SECRET = /zqx/i; // in every text and image address the erased player wrote or uploaded
const IDENTITY = /nikolaou/i; // their real name and email
const CHAR_NAME = /velkaris/i;
const CONTROL = /kvw-[a-z]+/gi; // the control player's markers
// Where the court keeps the name: the hierarchy and the Harpy's boon ledger
// (Storyteller-recorded court records, which a player's own export includes).
// Chat too: the character in play stays a contact there under its name (user 12-22).
const COURT_ROUTES = /^\/api\/(camarilla|court|boons|users\/me\/export|chat\/)/;
const JPEG = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 16, 74, 70, 73, 70, 0, 1, 1, 0, 0, 1]);

let pool, app;
const routes = [];
const deleted = [];
const values = new Set();
const controlIds = {};
let player, control, other, court, admin, session;
const erased = {}; // the erased player's row ids

const get = (who, url) => app.inject({ method: 'GET', url, headers: who ? { cookie: who.cookie } : {} });

async function loginAs(who) {
  const res = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: who.email, password: who.password } });
  who.cookie = extractSessionCookie(res);
}

// Everything a player can write or show others, each marked with `m`
// ('zqx' for the erased player, 'kvw' for the control). Returns the row ids.
async function seedPerson(who, name, m, otherCharId) {
  const U = who.user.id;
  const cdn = (n) => `https://img.miketsak.gr/uploads/${m}-${n}.webp`;
  const ids = {};
  const q = async (sql, params) => (await pool.query(sql, params))[0].insertId;
  await pool.query('UPDATE users SET avatar_url=?, avatar_url_thumb=?, discord_id=? WHERE id=?', [cdn('face'), cdn('facethumb'), `999${m}`, U]);
  ids.char = await q(
    "INSERT INTO characters (user_id, name, clan, xp, image_url, sheet, camarilla_titles, status) VALUES (?, ?, 'Toreador', 40, ?, ?, '[\"Harpy\"]', 3)",
    [U, name, cdn('portrait'), JSON.stringify({ is_active: true, backstory: `${m}-backstory` })]
  );
  ids.media = await q("INSERT INTO chat_media (uploader_id, filename, mime, size, data_url) VALUES (?, ?, 'image/jpeg', 10, ?)", [U, `${m}-photo.jpg`, cdn('chatphoto')]);
  ids.dm = await q('INSERT INTO chat_messages (sender_id, recipient_id, body, attachment_id) VALUES (?, ?, ?, ?)', [U, other.user.id, `${m}-dm`, ids.media]);
  ids.reply = await q("INSERT INTO chat_messages (sender_id, recipient_id, body, reply_to_id) VALUES (?, ?, 'Livia replies', ?)", [other.user.id, U, ids.dm]);
  ids.group = await q("INSERT INTO chat_groups (name, created_by) VALUES ('Cabal', ?)", [other.user.id]);
  await pool.query('INSERT INTO chat_group_members (group_id, user_id) VALUES (?, ?), (?, ?), (?, ?)', [ids.group, U, ids.group, other.user.id, ids.group, court.user.id]);
  ids.groupMsg = await q('INSERT INTO chat_group_messages (group_id, sender_id, body, is_pinned) VALUES (?, ?, ?, 1)', [ids.group, U, `${m}-group`]);
  await pool.query('INSERT INTO chat_group_messages (group_id, sender_id, body, forwarded_from) VALUES (?, ?, ?, ?)', [ids.group, other.user.id, `${m}-dm`, name]);
  ids.rumor = await q('INSERT INTO rumors (author_id, title, body, media_url) VALUES (?, ?, ?, ?)', [U, `${m}-rumor`, `${m}-rumorbody`, cdn('rumorimg')]);
  ids.news = await q(
    "INSERT INTO news_entries (author_id, type, title, body, journalist_name, media_url, published_at, is_private) VALUES (?, 'news', ?, ?, ?, ?, NOW(), 0)",
    [U, `${m}-news`, `${m}-newsbody`, name, cdn('newsimg')]
  );
  ids.codex = await q('INSERT INTO domain_codex_entries (division, user_id, character_id, text) VALUES (9903, ?, ?, ?)', [U, ids.char, `${m}-codex`]);
  ids.downtime = await q("INSERT INTO downtimes (character_id, title, body, status, scene_id) VALUES (?, ?, ?, 'needs a scene', 'scene-zz-1')", [ids.char, `${m}-downtime`, `${m}-downtimebody`]);
  await pool.query('INSERT INTO live_session_participants (session_id, user_id, character_id) VALUES (?, ?, ?)', [session, U, ids.char]);
  await pool.query(
    `INSERT INTO dice_rolls (user_id, character_id, session_id, pool, hunger, sides, results_json, successes, crit_pairs, messy_crit, bestial_failure, note, character_name)
     VALUES (?, ?, ?, 5, 1, 10, '[]', 2, 0, 0, 0, ?, ?)`, [U, ids.char, session, `${m}-roll`, name]
  );
  await pool.query("INSERT INTO snow_gifts (season, from_char, to_char, amount, landed, secret, seen, at_utc, will, note) VALUES (?, ?, ?, 5, 5, 0, 0, NOW(3), 0, ?)",
    [seasonKey(), ids.char, otherCharId, `${m}-gift`]);
  ids.retainer = await q("INSERT INTO retainers (character_id, name, tier, xp, avatar_url) VALUES (?, 'Ghoul', 1, 0, ?)", [ids.char, cdn('retainer')]);
  await pool.query('INSERT INTO snow_game (season, character_id, balance, total) VALUES (?, ?, 5000, 90000)', [seasonKey(), ids.char]);
  Object.values(ids).forEach((v) => values.add(v));
  return ids;
}

beforeAll(async () => {
  pool = await setupTestDatabase();
  await truncateAll();
  // No CDN or outside service is reached: image downloads answer with a JPEG.
  vi.stubGlobal('fetch', async () => new Response(JPEG, { status: 200 }));
  const noopLimiter = async () => {};
  app = buildApp({
    imageClient: { uploadImage: async () => ({ success: false }), deleteImage: async (f) => { deleted.push(f); return { success: true }; } },
    authLimiter: noopLimiter, moderateLimiter: noopLimiter, uploadLimiter: noopLimiter, readLimiter: noopLimiter, buyLimiter: noopLimiter,
    broadcastNtfyAlert: () => {}, sendPushNotification: async () => {}, sendResetEmailWithEmailJS: async () => {},
  });
  app.addHook('onRoute', (r) => routes.push(r));
  await app.ready();

  player = await registerUser(app, { email: `nikolaou-${Date.now()}@example.test`, displayName: 'Giorgos Nikolaou' });
  control = await registerUser(app);
  other = await registerUser(app);
  court = await registerUser(app);
  admin = await registerUser(app);
  await pool.query("UPDATE users SET role='courtuser' WHERE id=?", [court.user.id]);
  await pool.query("UPDATE users SET role='admin' WHERE id=?", [admin.user.id]);
  await loginAs(court);
  await loginAs(admin);

  // The snow game is live this season: its boards, market and gifts are swept too.
  await setSetting('snow_enabled', 'true');
  // Left over from an earlier run: these tables survive truncateAll.
  await pool.query("DELETE FROM boons WHERE from_name IN ('Velkaris', 'Kirrian')");
  await pool.query('DELETE FROM domain_claims WHERE division IN (9902, 9903)');
  const otherChar = (await pool.query("INSERT INTO characters (user_id, name, clan, xp, sheet) VALUES (?, 'Livia', 'Brujah', 40, '{\"is_active\":true}')", [other.user.id]))[0].insertId;
  const courtChar = (await pool.query("INSERT INTO characters (user_id, name, clan, xp, sheet) VALUES (?, 'Courtier', 'Ventrue', 40, '{\"is_active\":true}')", [court.user.id]))[0].insertId;
  await pool.query("INSERT INTO downtimes (character_id, title, body, status, scene_id) VALUES (?, 'Livia acts', 'body', 'needs a scene', 'scene-zz-1')", [otherChar]);
  const code = `Z${String(Date.now()).slice(-8)}`; // live_sessions survives truncateAll
  session = (await pool.query("INSERT INTO live_sessions (session_code, name, admin_id, status) VALUES (?, 'Night', ?, 'active')", [code, admin.user.id]))[0].insertId;
  await pool.query('INSERT INTO live_session_participants (session_id, user_id, character_id) VALUES (?, ?, ?), (?, ?, ?)',
    [session, other.user.id, otherChar, session, court.user.id, courtChar]);

  Object.assign(erased, await seedPerson(player, 'Velkaris', 'zqx', otherChar));
  Object.assign(controlIds, await seedPerson(control, 'Kvw-name', 'kvw', otherChar)); // the name is a marker too
  // Reactions stay (glyph and count); only who reacted is hidden. Both react to
  // Livia's reply and to the control's news piece.
  await pool.query(
    "INSERT INTO chat_message_reactions (message_table, message_id, user_id, emoji) VALUES ('chat_messages', ?, ?, 'fire'), ('chat_messages', ?, ?, 'kvw-emoji')",
    [erased.reply, player.user.id, controlIds.reply, control.user.id]
  );
  await pool.query('INSERT INTO announcement_reactions (announcement_id, user_id, emoji) VALUES (?, ?, \'fire\'), (?, ?, \'kvw-emoji\')',
    [controlIds.news, player.user.id, controlIds.news, control.user.id]);
  // A character retired long before, with no fate: it stays off the roster.
  await pool.query("INSERT INTO characters (user_id, retired_user_id, retired_at, name, clan, xp, sheet) VALUES (NULL, ?, '2025-01-01 00:00:00', 'Formerkin', 'Nosferatu', 0, '{\"is_active\":true}')",
    [player.user.id]);
  [otherChar, other.user.id, session, code, 9902, 9903, 'scene-zz-1', player.user.id, control.user.id].forEach((v) => values.add(v));
  await pool.query("INSERT INTO domain_claims (division, owner_character_id, owner_name, color) VALUES (9902, ?, 'Velkaris', '#aa0000')", [erased.char]);
  await pool.query("INSERT INTO domain_claims (division, owner_character_id, owner_name, color) VALUES (9903, ?, 'Livia', '#00aa00')", [otherChar]);
  await pool.query(
    "INSERT INTO boons (from_name, to_name, boon_level, level, status, date_incurred, description) VALUES ('Velkaris', 'Livia', 'Minor', 'minor', 'Owed', CURDATE(), 'a favor at Elysium')"
  );

  // Deleted before they asked: out of the live tables, image files still on the CDN.
  const gone = [
    ['news_entries', "INSERT INTO news_entries (author_id, type, title, body, media_url) VALUES (?, 'news', 'zqx-gone', 'zqx-gone', 'https://img.miketsak.gr/uploads/zqx-gonenews.webp')", player.user.id],
    ['retainers', "INSERT INTO retainers (character_id, name, tier, xp, avatar_url) VALUES (?, 'Ghoul', 1, 0, 'https://img.miketsak.gr/uploads/zqx-goneretainer.webp')", erased.char],
  ];
  for (const [table, sql, owner] of gone) {
    const [r] = await pool.query(sql, [owner]);
    await pool.query(`DELETE FROM ${table} WHERE id = ?`, [r.insertId]);
  }

  const erase = await app.inject({
    method: 'POST', url: `/api/admin/users/${player.user.id}/erase`, headers: { cookie: admin.cookie }, payload: { confirm_email: player.email },
  });
  expect(erase.statusCode).toBe(200);
  [[{ id: erased.archive }]] = await pool.query('SELECT id FROM users WHERE archived_character_id = ?', [erased.char]);
  values.add(erased.archive);
}, 60000);

afterAll(async () => {
  vi.unstubAllGlobals();
  await app?.close(); // the real app's onClose (plugins/observability.js) ends the pool itself
});

// Every GET route, each :param filled with each id of the people, rows and
// places involved, with and without the common query filters. Returns what
// leaked, and which control markers were seen.
async function sweep(who) {
  const vals = [...values];
  const query = [
    '',
    // q=z: a search would match the erased "zqx" text (and the marker never echoes back from the URL).
    `?user_id=${player.user.id}&character_id=${erased.char}&q=z&search=z&limit=all`,
    `?user_id=${erased.archive}&userId=${erased.archive}&characterId=${erased.char}&all=1`,
    `?user_id=${control.user.id}&q=k&search=k&limit=all`,
  ];
  const urls = [];
  for (const r of routes) {
    if (![].concat(r.method).includes('GET') || /\/stream$/.test(r.url) || r.url.includes('*')) continue;
    let paths = [r.url];
    for (const p of r.url.match(/:[A-Za-z_]+/g) || []) paths = paths.flatMap((u) => vals.map((v) => u.replace(p, encodeURIComponent(v))));
    for (const p of paths.slice(0, 600)) for (const q of query) urls.push([r.url, p + q]);
  }
  const hits = [];
  const seen = new Set();
  let ok = 0;
  for (let i = 0; i < urls.length; i += 16) {
    await Promise.all(urls.slice(i, i + 16).map(async ([route, url]) => {
      const res = await Promise.race([get(who, url), new Promise((done) => setTimeout(() => done(null), 5000))]);
      if (!res) return;
      if (res.statusCode === 200) ok++;
      const text = `${res.body}\n${res.headers.location || ''}`;
      for (const k of text.match(CONTROL) || []) seen.add(k.toLowerCase());
      const at = text.search(SECRET);
      if (res.statusCode === 429) hits.push({ url, why: 'rate limited: would hide a leak' });
      if (at >= 0) hits.push({ url, why: 'erased content', near: text.slice(Math.max(0, at - 120), at + 40) });
      if (IDENTITY.test(text)) hits.push({ url, why: 'real identity' });
      // The home page's recent chats list it by name too (chat, user 12-22).
      const nameAt = text.replace(/"partnerName":"[^"]*"/g, '').search(CHAR_NAME);
      if (nameAt >= 0 && !COURT_ROUTES.test(route)) hits.push({ url, why: 'character name outside the court', near: text.slice(Math.max(0, nameAt - 160), nameAt + 40) });
    }));
  }
  return { hits, seen: [...seen].sort(), requests: urls.length, ok };
}

// What each viewer reaches for the control player: the erased player's same rows
// are proven unserved only where the control's were served.
// (Snow gift notes are shown once, then marked seen: checked on their own below.)
const SHARED = ['kvw-name', 'kvw-dm', 'kvw-face', 'kvw-facethumb', 'kvw-group', 'kvw-newsbody', 'kvw-news', 'kvw-newsimg',
  'kvw-portrait', 'kvw-retainer', 'kvw-roll', 'kvw-rumor', 'kvw-rumorbody', 'kvw-rumorimg', 'kvw-codex', 'kvw-emoji'];
const REACHED = { player: [...SHARED, 'kvw-chatphoto'], court: SHARED };

describe('after an erasure', () => {
  // First, before any sweep marks the gifts seen.
  it('a snow gift shows its recipient the control note, and only the placeholder from the erased player', async () => {
    const res = await get(other, '/api/snow/me');
    expect(res.statusCode).toBe(200);
    const gifts = JSON.parse(res.body).gifts;
    expect(gifts.map((g) => g.note)).toEqual(expect.arrayContaining(['kvw-gift', REMOVED]));
    expect(res.body).not.toMatch(SECRET);
    expect(res.body).not.toMatch(CHAR_NAME);
  });

  it.each([['a player', () => other, 'player'], ['a court user', () => court, 'court'], ['a visitor', () => null, 'visitor']])(
    'no GET route serves anything erased to %s', async (_label, who, key) => {
      const { hits, seen, requests, ok } = await sweep(who());
      expect(requests).toBeGreaterThan(1000);
      expect(ok).toBeGreaterThan(50); // the sweep really reached data, not just refusals
      if (REACHED[key]) expect(seen).toEqual(expect.arrayContaining(REACHED[key]));
      console.log(`[sweep ${key}] ${requests} requests, ${ok} OK, control markers seen: ${seen.join(' ')}`);
      expect(hits).toEqual([]);
    }, 600000);

  it.each([['a player', () => other], ['a court user', () => court]])(
    'the court hierarchy shows %s the character still in play: name, titles, clan, no portrait, no fate', async (_l, who) => {
      const roster = await get(who(), '/api/camarilla/roster');
      expect(roster.body).not.toMatch(SECRET);
      expect(roster.body).not.toMatch(/Formerkin/);
      const entry = JSON.parse(roster.body).roster.find((r) => r.type === 'player' && r.id === erased.char);
      expect(entry).toMatchObject({ name: 'Velkaris', clan: 'Toreador', titles: ['Harpy'], image_url: null });
      expect(entry.has_avatar).toBeFalsy();
      for (const fate of ['is_deceased', 'is_left', 'is_missing', 'is_exiled', 'is_bloodhunted']) expect(entry[fate]).toBeFalsy();
    });

  it('chat keeps the character in play: a contact under its name, not a past one, and reachable', async () => {
    const contacts = JSON.parse((await get(other, '/api/chat/users')).body).users;
    expect(contacts.find((u) => u.id === erased.archive)).toMatchObject({ char_name: 'Velkaris', is_archived: false, is_active: true, avatar_url: null });
    // Listed to everyone, like any character in play, not only to those who wrote to it.
    const forCourt = JSON.parse((await get(court, '/api/chat/users')).body).users;
    expect(forCourt.find((u) => u.id === erased.archive)).toMatchObject({ char_name: 'Velkaris', is_active: true });
    const sent = await app.inject({
      method: 'POST', url: '/api/chat/messages', headers: { cookie: other.cookie }, payload: { recipient_id: erased.archive, body: 'Still there?' },
    });
    expect(sent.statusCode).toBeLessThan(300);
  });

  it('chat reactions keep the glyph and count; the reactor shows as the character, never the person', async () => {
    const res = await app.inject({
      method: 'POST', url: '/api/chat/messages/reactions/batch', headers: { cookie: other.cookie },
      payload: { table: 'chat_messages', ids: [erased.reply, controlIds.reply] },
    });
    expect(res.statusCode).toBe(200);
    expect(res.body).toMatch(/Kvw-name/);
    expect(res.body).toContain('fire');
    expect(res.body).toMatch(CHAR_NAME); // chat keeps the character in play by name (user 12-22)
    expect(res.body).not.toMatch(IDENTITY);
    const news = await get(other, `/api/news/${controlIds.news}/reactions`);
    expect(news.body).toContain(REMOVED);
    expect(news.body).not.toMatch(CHAR_NAME);
  });

  it('serves no image: the chat image is gone and every CDN file was deleted', async () => {
    const media = await get(other, `/api/chat/media/${erased.media}`);
    expect(media.statusCode).toBe(404);
    expect(media.headers.location).toBeUndefined();
    expect(deleted.filter((f) => f.startsWith('zqx')).sort()).toEqual(
      ['zqx-chatphoto.webp', 'zqx-face.webp', 'zqx-facethumb.webp', 'zqx-gonenews.webp', 'zqx-goneretainer.webp', 'zqx-newsimg.webp', 'zqx-portrait.webp', 'zqx-retainer.webp', 'zqx-rumorimg.webp']
    );
    expect(deleted.some((f) => f.startsWith('kvw'))).toBe(false);
  });

  it('admins still reach every original, images included, and only admins', async () => {
    const res = await get(admin, `/api/admin/users/${player.user.id}/erased-content`);
    const items = JSON.parse(res.body).items;
    expect(items.map((i) => i.original)).toEqual(expect.arrayContaining([
      'zqx-dm', 'zqx-group', 'zqx-rumor', 'zqx-rumorbody', 'zqx-news', 'zqx-newsbody', 'zqx-codex', 'zqx-downtime', 'zqx-downtimebody',
      'zqx-roll', 'zqx-gift', 'Velkaris',
    ]));
    const files = items.filter((i) => i.source_column.endsWith(':file'));
    expect(files).toHaveLength(9);
    const file = await get(admin, `/api/admin/erased-content/${files[0].id}/file`);
    expect(file.statusCode).toBe(200);
    expect(file.headers['content-type']).toBe('image/jpeg');
    expect(Buffer.compare(file.rawPayload, JPEG)).toBe(0);
    for (const who of [other, court, null]) {
      expect((await get(who, `/api/admin/erased-content/${files[0].id}/file`)).statusCode).not.toBe(200);
      expect((await get(who, `/api/admin/users/${player.user.id}/erased-content`)).statusCode).not.toBe(200);
      expect((await get(who, `/api/admin/users/${player.user.id}/export`)).statusCode).not.toBe(200);
    }

    const logs = JSON.parse((await get(admin, '/api/admin/chat/all')).body).messages;
    expect(logs.find((msg) => msg.id === erased.dm)).toMatchObject({ body: 'zqx-dm', sender_char_name: 'Velkaris' });
    const exported = JSON.parse((await get(admin, `/api/admin/users/${player.user.id}/export`)).body);
    expect(exported.characters.map((ch) => ch.name).sort()).toEqual(['Formerkin', 'Velkaris']);
    expect(exported.erased_content.length).toBe(items.length);
  });
});
