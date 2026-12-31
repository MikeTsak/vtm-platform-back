// routes/snow.js
//
// The Christmas snow game (front/src/components/Snowfall.jsx + SnowGame.jsx):
// a Cookie-Clicker-style idle game. Catching the first golden snowflake unlocks
// it; then the player clicks a big snowball, buys helpers, helper upgrades and
// tools, catches golden (buffs) and red (gamble) flakes, covers up Masquerade
// breaches, opens advent presents, commits Diablerie, gifts snow, and climbs a
// winter leaderboard (plus a clan board and past champions). Rules and numbers
// live in services/snowGame.js.
//
// Server-authoritative: every request settles production up to the server's
// clock inside a row-locked transaction; the browser only reports how many
// clicks it saw (capped) and whether it covered a breach up (that report can
// only ever cost the player). Only playable while the admin has snow on
// (app_settings snow_enabled), and only by a player with a character. Boards
// show character names only, never a hidden character (is_hidden), who plays
// unranked and can't be gifted to.
const { getSetting, setSetting } = require('../utils/settings');
const { bannerEmitter } = require('../services/banner');
const game = require('../services/snowGame');
const { isAdmin } = require('../services/guards');
const { buildSnowStats, grassPlayers, skiPlayers } = require('../services/snowStats');
const { buildFeed, big } = require('../services/snowFeed');
const casino = require('../services/snowCasino');
const poker = require('../services/snowPoker');
const bjm = require('../services/snowBlackjack');
const roulette = require('../services/snowRoulette');
const carols = require('../services/snowCarols');
const ely = require('../services/snowElysium');
const mkt = require('../services/snowMarket');
const ski = require('../services/snowSki');
const paper = require('../services/snowPaper');
const { parseSheet } = require('../utils/sheet');
const { sendPushNotification } = require('../services/push');
const crypto = require('crypto');

// SNOW_CACHE_MS (read per call) overrides the short per-process caches below; tests set 0.
const cacheMs = (dflt) => (process.env.SNOW_CACHE_MS === undefined ? dflt : Number(process.env.SNOW_CACHE_MS));
const AWAY_REPORT_SECS = 300; // "while you were away" shows after 5 minutes gone

module.exports = async function (fastify, opts) {
  const { pool, authRequired, requireAdmin } = opts;

  // Admin > Snow: the season in stat cards (services/snowStats.js) plus the switch state.
  fastify.get('/api/admin/snow/stats', { preHandler: [authRequired, requireAdmin] }, async () => ({
    enabled: (await getSetting('snow_enabled', 'false')) === 'true',
    season_open: game.seasonOpen(),
    ...(await buildSnowStats(pool, new Date(), { doors: await carolHosts(), strikeId: game.parseStrike(await getSetting('snow_strike', ''))?.id })), // the Κάλαντα doors: hidden hosts never show; the Haven: this weekend's houses
  }));

  const gate = async (req, reply) => {
    if (!game.seasonOpen()) return reply.code(403).send({ error: 'The snow season is over. See you in December.' });
    if ((await getSetting('snow_enabled', 'false')) !== 'true') {
      return reply.code(403).send({ error: 'The snow has stopped falling.' });
    }
    // Every click (1/s per player) passes through here: after the first lookup the
    // player's identity is reused for 30 s instead of costing ~4 pool queries each time.
    const hit = gateCache.get(req.user.id);
    if (hit && Date.now() - hit.at < cacheMs(30000) && hit.snow.season === game.seasonKey()) { req.snow = { ...hit.snow }; return; }
    const [[ch]] = await pool.query('SELECT id, is_hidden FROM characters WHERE user_id = ? ORDER BY id LIMIT 1', [req.user.id]);
    // Admins have no character: they get a practice row keyed -user_id, which no
    // board/clan/gift query can reach (they all JOIN characters), and can't gift.
    if (!ch && !isAdmin(req.user)) return reply.code(403).send({ error: 'You need a character to play.' });
    // The save belongs to the player: a new character after a death plays the old character's save under
    // the old name and clan (snow_identity, shown through CHARS_SQL), nothing is moved. Pinned the first
    // time the player opens the game with a new character; a restored character is simply current again.
    let playId = ch?.id;
    if (ch) {
      const [[si]] = await pool.query('SELECT character_id FROM snow_identity WHERE user_id = ?', [req.user.id]);
      if (si) playId = si.character_id;
      else {
        const [[old]] = await pool.query(
          `SELECT o.id FROM characters o WHERE o.retired_user_id = ? AND o.user_id IS NULL AND ${game.savedSql('o')} ORDER BY o.id LIMIT 1`, [req.user.id]);
        if (old) {
          await pool.query('INSERT IGNORE INTO snow_identity (user_id, character_id) VALUES (?, ?)', [req.user.id, old.id]);
          playId = old.id;
        }
      }
    }
    const [[me]] = isAdmin(req.user) ? await pool.query('SELECT display_name FROM users WHERE id = ?', [req.user.id]) : [[null]];
    // User #3 (the one the ΑΑΔΕ's cuts go to) trades on the stock market in the open, as ΕΣΠΑ (user 12-21); still unranked everywhere else.
    const aade = req.user.id === game.ESPA.userId && isAdmin(req.user);
    req.snow = !ch && me?.display_name === game.THYMIOS.st
      ? { season: game.seasonKey(), charId: game.THYMIOS.id, hidden: false } // plays and ranks as the NPC
      : ch
      ? { season: game.seasonKey(), charId: playId, hidden: !!ch.is_hidden || isAdmin(req.user), admin: isAdmin(req.user), aade } // admin snow never ranks or counts
      : { season: game.seasonKey(), charId: -req.user.id, hidden: true, practice: true, aade };
    await pool.query('INSERT IGNORE INTO snow_game (season, character_id) VALUES (?, ?)', [req.snow.season, req.snow.charId]);
    gateCache.set(req.user.id, { at: Date.now(), snow: req.snow });
  };
  const gateCache = new Map(); // ponytail: grows by one entry per player; fine at this scale
  // ΑΑΔΕ's cut (gift and will tax, piles left to it) is paid into the balance of the admin ΕΣΠΑ,
  // user #3 (was: the display name "admin", user's rule 12-15), on its own save: the character's if it has one, else
  // its practice row. Balance only: never the board total. Runs inside the payer's transaction (conn).
  async function payAade(conn, season, amount) {
    const cut = Math.floor(amount);
    if (!(cut >= 1)) return;
    const [[a]] = await conn.query("SELECT id FROM users WHERE role = 'admin' AND id = ?", [game.ESPA.userId]);
    if (!a) return;
    const [[ch]] = await conn.query('SELECT id FROM characters WHERE user_id = ? ORDER BY id LIMIT 1', [a.id]);
    await conn.query(
      'INSERT INTO snow_game (season, character_id, balance) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE balance = balance + VALUES(balance)',
      [season, ch ? ch.id : -a.id, cut]
    );
  }
  // The grass day (game.grassDay): the game is shut for everyone, only /api/snow/grass answers.
  const closed = async (req, reply) => {
    if (game.grassNow()) return reply.code(403).send({ error: "The snow game is closed. It's Christmas, go touch some grass." });
  };
  const pre = { preHandler: [authRequired, closed, gate] };
  const adminOnly = { preHandler: [authRequired, requireAdmin] };
  const LOCKED = { fail: { code: 403, error: 'Catch a golden snowflake first.' } };
  const goldenCooldown = (s, now) => (game.liveActive(s.live, 'golden_rain', now) ? game.RAIN_COOLDOWN_SECS : game.GOLDEN_COOLDOWN_SECS);

  // Locks the player's row, settles production up to now, runs `act(s, now,
  // conn)` (which mutates the state, or returns { fail: { code, error } } to
  // change nothing), checks achievements, then saves. Only the connection is
  // used inside: never the pool. Actions log what happened with s.log(kind,
  // ref, amount) (snow_events); clicks, play time and snow earned are summed
  // into the player's current hour (snow_activity). Both in UTC, in the same
  // transaction as the save.
  // The live event (Admin > Snow) and the city goal live in app_settings; the
  // event is read on every request, so it is cached a few seconds per process.
  let liveCache = { at: 0, v: null };
  async function liveNow() {
    if (Date.now() - liveCache.at > 5000) liveCache = { at: Date.now(), v: game.parseLive(await getSetting('snow_live', '')) };
    return liveCache.v;
  }
  const liveOut = (live, now) => (live && now < live.until_ms
    ? { id: live.id, kind: live.kind, name: game.LIVE[live.kind].name, desc: game.LIVE[live.kind].desc, until_ms: live.until_ms } : null);
  async function goalNow() {
    try {
      const g = JSON.parse(await getSetting('snow_goal', '') || 'null');
      return g && g.id && g.target > 0 ? g : null;
    } catch { return null; }
  }
  // The Helpers' strike (snow_strike, see services/snowGame.js): cached a few seconds like the live
  // event, with the union's size (characters that paid dues / characters playing). The pay share is
  // read from it on every settle, so it must be resolved before withRow takes its connection.
  // ponytail: the share is live, not frozen at from_ms; a character that stops being active mid-strike moves it a hair.
  let strikeCache = { at: 0, v: null };
  async function strikeNow() {
    if (Date.now() - strikeCache.at < cacheMs(5000)) return strikeCache.v;
    const st = game.parseStrike(await getSetting('snow_strike', ''));
    let v = null;
    if (st) {
      const season = game.seasonKey();
      const [[{ players }]] = await pool.query(
        `SELECT COUNT(*) AS players FROM snow_game g JOIN ${game.CHARS_SQL} c ON c.id = g.character_id
          WHERE g.season = ? AND g.last_golden_at IS NOT NULL AND ${game.activeSql()}`, [season]);
      const [[{ members }]] = await pool.query(
        `SELECT COUNT(DISTINCT e.character_id) AS members FROM snow_events e JOIN ${game.CHARS_SQL} c ON c.id = e.character_id
          WHERE e.season = ? AND e.kind = 'dues' AND e.ref = ? AND ${game.activeSql()}`, [season, st.id]);
      const share = Number(players) > 0 ? Number(members) / Number(players) : 0;
      v = { ...st, players: Number(players), members: Number(members), share, pay: game.strikePay(share) };
    }
    strikeCache = { at: Date.now(), v };
    return v;
  }
  // What a player sees of the strike: nothing before the union opens, and nothing once it is over
  // for anyone with no refund to take.
  function strikeView(s, now) {
    const k = s.strike;
    if (!k || now < k.open_ms) return null;
    const joined = s.stats.strike_dues === k.id;
    const claimed = s.stats.strike_claimed === k.id;
    const phase = now < k.from_ms ? 'open' : now < k.until_ms ? 'on' : 'over';
    if (phase === 'over' && (!joined || claimed)) return null;
    const paid = joined ? Number(s.stats.strike_paid) || 0 : 0;
    return {
      phase, open_ms: k.open_ms, from_ms: k.from_ms, until_ms: k.until_ms,
      members: k.members, players: k.players, share: k.share, pay: k.pay, tiers: game.STRIKE_TIERS,
      dues_pct: game.STRIKE_DUES_SHARE, dues: Math.floor(s.balance * game.STRIKE_DUES_SHARE), dues_min: game.STRIKE_DUES_MIN,
      joined, paid, claimed, refund: joined ? game.strikeRefund(paid, k.share) : 0,
    };
  }

  // Snow cleared by active players since the goal started (by the hour, so the
  // goal's first hour counts whole), up to its deadline.
  async function goalProgress(g, season) {
    const hour = (ms) => new Date(Math.floor(ms / 3600e3) * 3600e3).toISOString().slice(0, 19).replace('T', ' ');
    const [[{ p }]] = await pool.query(
      `SELECT COALESCE(SUM(a.snow), 0) AS p FROM snow_activity a JOIN ${game.CHARS_SQL} c ON c.id = a.character_id
        WHERE a.season = ? AND a.hour_utc >= ? AND a.hour_utc < ? AND ${game.activeSql()}`,
      [season, hour(g.from_ms), hour(g.until_ms + 3600e3 - 1)]
    );
    return Number(p) || 0;
  }

  // opts.before(conn) runs first in the same transaction: the poker table is
  // locked there, so a poker request always locks table then player, never the reverse.
  const utc = (ms) => new Date(ms).toISOString().slice(0, 23).replace('T', ' ');
  async function withRow(ids, act, opts = {}) {
    const live = await liveNow(); // before the connection: never await the pool while holding one
    const strike = await strikeNow();
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      const pre = opts.before ? await opts.before(conn) : null;
      const [[r]] = await conn.query(
        `SELECT balance, total, tool, helpers, tick_ms, click_ms, buff, buff_until_ms, upgrades, achievements, stats,
                prestige, blood, perks, hunger, hunger_ms, beast_until_ms, halt_until_ms,
                (last_golden_at IS NOT NULL) AS unlocked,
                TIMESTAMPDIFF(SECOND, last_golden_at, NOW()) AS since_golden
           FROM snow_game WHERE season = ? AND character_id = ? FOR UPDATE`,
        [ids.season, ids.charId]
      );
      const now = Date.now();
      const num = (v) => (v == null ? null : Number(v));
      const s = {
        balance: Number(r.balance), total: Number(r.total), tool: Number(r.tool),
        helpers: game.parseHelpers(r.helpers), upgrades: game.parseList(r.upgrades),
        achievements: game.parseList(r.achievements), stats: game.parseStats(r.stats),
        prestige: Number(r.prestige) || 0, blood: Number(r.blood) || 0, perks: game.parseList(r.perks), hunger: Number(r.hunger) || 0, hunger_ms: num(r.hunger_ms),
        beast_until_ms: num(r.beast_until_ms), halt_until_ms: num(r.halt_until_ms),
        tick_ms: num(r.tick_ms), click_ms: num(r.click_ms),
        buff: r.buff, buff_until_ms: num(r.buff_until_ms), unlocked: !!r.unlocked,
        since_golden: num(r.since_golden), golden_now: false, live, strike,
      };
      const events = [];
      // at: when it happened, if not now (the Haven's moments carry their game time)
      s.log = (kind, ref = null, amount = null, at = now) => events.push([kind, ref == null ? null : String(ref).slice(0, 32), amount, Math.min(at, now)]);
      s.bets = []; // casino bets in full, for snow_casino_bets
      s.carols = []; // Κάλαντα songs in full, for snow_carol_runs (carolRow)
      s.casino_net = 0; // what the casino moved total by: kept out of snow_activity (city goal, stats)
      const before = { total: s.total, clicks: game.stat(s, 'clicks'), play: game.stat(s, 'play_s') };
      // Everyone plays (user 12-17): a save opens unlocked the first time it is read, with the starter
      // gift the first golden flake used to give. last_golden_at is still "playing" everywhere else.
      if (!s.unlocked) {
        s.unlocked = true;
        s.golden_now = true;
        s.since_golden = 0; // the golden flake cooldown starts now, like after a catch
        s.tick_ms = now;
        s.balance += game.STARTER_GIFT;
        s.total += game.STARTER_GIFT;
        s.log('unlock', 'auto', game.STARTER_GIFT);
      }
      // Helpers only work once the game is unlocked.
      const made = s.unlocked ? game.produced(s, now, live, strike) : { secs: 0, amount: 0 };
      s.balance += made.amount;
      s.total += made.amount;
      if (s.unlocked) { s.tick_ms = now; game.noteNight(s, now); game.notePlay(s, now); }
      // the Haven (services/snowElysium.js) runs on by itself; its snow is cleared once collected
      if (strike && ely.founded(s.stats.ely) && s.stats.ely.sid === strike.id) ely.settle(s.stats.ely, now, strike); // the snow waits in the rooms for a tap
      const repaired = game.repairPotency(s);
      if (repaired) s.log('repair', 'potency', repaired);
      s.podium = ski.collect(s, game.perSec(s)); // Κατάβαση: a top three place waiting to be paid
      if (s.podium) s.log('ski_podium', s.podium.place, s.podium.amount);

      const out = (await act(s, now, conn, pre)) || {};
      if (out.fail) { await conn.rollback(); return { fail: out.fail }; }
      if (made.secs >= game.offlineCap(s)) s.stats.long_sleep = 1;
      const fresh = s.unlocked ? game.checkAchievements(s, now) : [];
      for (const id of fresh) s.log('badge', id);
      if (s.stats.ely?.ev) { for (const [kind, ref, amount, at] of s.stats.ely.ev) s.log(kind, ref, amount, at); delete s.stats.ely.ev; } // the Haven's moments (snowElysium note())
      await conn.query(
        `UPDATE snow_game
            SET balance = ?, total = ?, tool = ?, helpers = ?, tick_ms = ?, click_ms = ?, buff = ?, buff_until_ms = ?,
                upgrades = ?, achievements = ?, stats = ?, prestige = ?, blood = ?, perks = ?, hunger = ?, hunger_ms = ?,
                beast_until_ms = ?, halt_until_ms = ?,
                last_golden_at = IF(?, NOW(), last_golden_at)
          WHERE season = ? AND character_id = ?`,
        [s.balance, s.total, s.tool, JSON.stringify(s.helpers), s.tick_ms, s.click_ms, s.buff, s.buff_until_ms,
          JSON.stringify(s.upgrades), JSON.stringify(s.achievements), JSON.stringify(s.stats), s.prestige, s.blood, JSON.stringify(s.perks), s.hunger, s.hunger_ms,
          s.beast_until_ms, s.halt_until_ms,
          s.golden_now ? 1 : 0, ids.season, ids.charId]
      );
      if (events.length) {
        await conn.query(
          'INSERT INTO snow_events (season, character_id, kind, ref, amount, at_utc) VALUES ?',
          [events.map(([kind, ref, amount, at]) => [ids.season, ids.charId, kind, ref, amount, new Date(at).toISOString().slice(0, 23).replace('T', ' ')])]
        );
      }
      if (s.bets.length) {
        await conn.query('INSERT INTO snow_casino_bets (season, character_id, game, stake, payout, net, detail, at_utc) VALUES ?',
          [s.bets.map(([g, stake, payout, detail]) => [ids.season, ids.charId, g, stake, payout, payout - stake, JSON.stringify(detail ?? null), utc(now)])]);
      }
      if (s.carols.length) {
        await conn.query(
          `INSERT INTO snow_carol_runs (season, character_id, host, host_name, song, speed, part, group_id, practice, grade, hits, tiles, encore, score, perfect,
                                        reward, first_treat, again, orn_new, expired, started_at, ended_at) VALUES ?`,
          [s.carols.map((c) => [ids.season, ids.charId, c.host, c.host_name, c.song, c.speed, c.part, c.group_id, c.practice, c.grade, c.hits, c.tiles, c.encore, c.score,
            c.perfect, c.reward, c.first_treat, c.again, c.orn_new, c.expired, utc(c.started_at), c.ended_at == null ? null : utc(c.ended_at)])]);
      }
      const d = {
        clicks: Math.round(game.stat(s, 'clicks') - before.clicks),
        play: Math.floor(game.stat(s, 'play_s')) - Math.floor(before.play), // whole seconds, telescoping: no fraction is lost
        snow: Math.max(0, s.total - before.total - s.casino_net),
      };
      if (d.clicks > 0 || d.play > 0 || d.snow > 0) {
        await conn.query(
          `INSERT INTO snow_activity (season, character_id, hour_utc, clicks, play_s, snow)
           VALUES (?, ?, DATE_FORMAT(UTC_TIMESTAMP(), '%Y-%m-%d %H:00:00'), ?, ?, ?)
           ON DUPLICATE KEY UPDATE clicks = clicks + VALUES(clicks), play_s = play_s + VALUES(play_s), snow = snow + VALUES(snow)`,
          [ids.season, ids.charId, Math.max(0, d.clicks), Math.max(0, d.play), d.snow]
        );
      }
      await conn.commit();
      return { s, now, made, out, fresh };
    } catch (e) {
      await conn.rollback().catch(() => {});
      throw e;
    } finally {
      conn.release();
    }
  }

  // The leaderboard is the same for everyone and every click response carries it,
  // so one query per season per 3 s (shared promise: no stampede) instead of one
  // per click. Rank is counted from it, so it can lag by those seconds.
  const boardCache = new Map();
  function boardRows(season) {
    const hit = boardCache.get(season);
    if (hit && Date.now() - hit.at < cacheMs(3000)) return hit.p;
    const p = pool.query(
      `SELECT g.character_id, g.total, g.tool, c.name
         FROM snow_game g JOIN ${game.CHARS_SQL} c ON c.id = g.character_id
        WHERE g.season = ? AND g.total > 0 AND ${game.scoredSql()}
        ORDER BY g.total DESC, g.character_id`, // everyone in play, not just a top 10 (user 12-15)
      [season]
    ).then(([rows]) => rows);
    boardCache.set(season, { at: Date.now(), p });
    p.catch(() => boardCache.delete(season));
    return p;
  }

  async function view(ids, s, now, fresh = []) {
    const board = await boardRows(ids.season);
    const ahead = board.filter((b) => Number(b.total) > s.total).length;
    const buff = game.buffActive(s, now);
    const advent = game.adventToday(now);
    const giftWait = Math.max(0, Math.ceil(((Number(s.stats.gift_ms) || 0) + game.GIFT_COOLDOWN_SECS * 1000 - now) / 1000));
    return {
      season: ids.season,
      unlocked: s.unlocked,
      balance: s.balance,
      total: s.total,
      ski_prize: s.podium || undefined, // Κατάβαση: a top three place, paid just now
      tool: s.tool,
      per_sec: game.perSec(s) * game.factorAt(s, now, game.eventDay(now) ? now : null, s.live, s.strike),
      live: liveOut(s.live, now),
      strike: strikeView(s, now),
      ely: s.strike && now >= s.strike.open_ms && (ely.isOpen(s.strike, now) || elyHouse(s)) ? { open: ely.isOpen(s.strike, now) } : undefined, // the Haven tab: nothing before it opens
      per_click: game.perClick(s, now),
      mult: game.mult(s),
      buff: buff ? { kind: buff, name: game.BUFFS[buff].name, left_ms: s.buff_until_ms - now } : null,
      hunger: game.hungerNow(s, now),
      hunger_max: game.HUNGER_MAX,
      hunger_per_click: game.hungerPerClick(s),
      hunger_decay: game.HUNGER_DECAY,
      beast_ms: game.beastActive(s, now) ? s.beast_until_ms - now : 0,
      halt_ms: game.halted(s, now) ? s.halt_until_ms - now : 0,
      event: game.eventDay(now),
      advent: !!advent && s.stats.advent_last !== advent,
      prestige: s.prestige,
      prestige_next: game.prestigeFor(s.total),
      prestige_need: game.prestigeNeed(s.prestige + 1), // season total for the next level
      prestige_after: game.prestigeNeed(Math.max(s.prestige, game.prestigeFor(s.total)) + 1), // season total for one level more than drinking now gives
      prestige_bonus: game.PRESTIGE_BONUS,
      prestige_unit: game.PRESTIGE_UNIT, // level L at L^3 * unit cleared
      blood: s.blood,
      perks: game.PERKS.map((x) => ({ ...x, owned: game.hasPerk(s, x.id), rank: game.perkRank(s, x.id), cost: game.perkCost(s, x) })),
      offline_hours: game.offlineCap(s) / 3600,
      gift_wait_s: giftWait,
      gift_max: Math.floor(s.balance * game.GIFT_MAX_SHARE),
      gift_min: game.GIFT_MIN,
      gift_tax: game.GIFT_TAX,
      tools: game.TOOLS,
      next_tool_price: game.nextToolPrice(s.tool),
      helpers: game.HELPERS.map((h) => ({
        ...h, owned: s.helpers[h.id], price: game.helperPrice(h.id, s.helpers[h.id], s), mult: game.helperMult(h.id, s.upgrades),
        // the whole price of buying 10, 20, 50 or 100 at once (the screen never works it out itself)
        prices: Object.fromEntries(game.BUY_COUNTS.filter((n) => n > 1).map((n) => [n, game.helperPriceN(h.id, s.helpers[h.id], n, s)])),
      })),
      buy_counts: game.BUY_COUNTS,
      // upgrades the player can see: bought, or unlocked by owning enough
      upgrades: game.UPGRADES
        .filter((u) => s.upgrades.includes(u.id) || s.helpers[u.helper] >= u.at)
        .map((u) => ({ ...u, price: game.upgradePrice(s, u), owned: s.upgrades.includes(u.id) })),
      // an unearned secret badge shows nothing but that it exists: not even its id (readable in the
      // browser's network tab), only a running number
      achievements: game.ACHIEVEMENTS.filter((a) => !a.event || s.achievements.includes(a.id)).map(({ test, event, ...a }, k) => {
        const earned = s.achievements.includes(a.id);
        return a.secret && !earned ? { id: `secret-${k}`, secret: true, name: '???', desc: 'A secret badge.', earned } : { ...a, earned };
      }),
      blood_bonus: game.bloodBonus(s),
      fresh_achievements: fresh,
      max_cps: game.MAX_CPS,
      board: board.map((b, i) => ({ rank: i + 1, name: b.name, total: Number(b.total), tool: Number(b.tool), me: b.character_id === ids.charId })),
      my_rank: s.total > 0 && !ids.hidden ? Number(ahead) + 1 : null,
      hidden: ids.hidden, // a hidden character plays unranked
      practice: !!ids.practice, // admin without a character
      aade: !!ids.aade, // ΕΣΠΑ: the admin with unlimited snow on the market and in gifts
      no_gossip: !!s.stats.no_gossip, // kept out of the news bar's made-up gossip
      casino: await casinoView(s, now),
      // Κάλαντα: only on a carol day, like the casino (nothing at all on other days)
      carols: (await carolDays()).includes(game.athens(now).date) ? { open: true } : undefined,
      ski: (await skiDays()).includes(game.athens(now).date) ? { open: true } : undefined, // Κατάβαση στην Πάρνηθα: the same
      // the stock market: from its opening to the season's end (results after Christmas), nothing before
      market: await marketTab(now),
      gift_bonus: s.stats.tgift_on ? Number(s.stats.tgift) || 0 : 0,
    };
  }

  async function marketTab(now) {
    const cfg = await marketCfg();
    return mktVisible(cfg, now) ? { open: now < cfg.close_ms, close_ms: cfg.close_ms } : undefined;
  }

  const send = async (reply, ids, res, extra = {}) => {
    if (res.fail) {
      const r = await withRow(ids, () => {}); // a fresh view so the screen can correct itself
      return reply.code(res.fail.code).send({ error: res.fail.error, ...(await view(ids, r.s, r.now)) });
    }
    return { ...extra, ...(await view(ids, res.s, res.now, res.fresh)) };
  };

  fastify.get('/api/snow/me', pre, async (req, reply) => {
    await pokerSweep(req.snow.season).catch((e) => req.log.warn({ err: e }, 'poker sweep failed'));
    await marketSweep(req.snow.season).catch((e) => req.log.warn({ err: e }, 'market sweep failed')); // Christmas: cash everyone out
    // Κάλαντα: παρέες that sang at my door since I last looked (names only) and how many wait for
    // my answer; the treats of doors that answered my παρέες (collected here too, so a treat lands
    // even with the Κάλαντα tab closed); the city's tree. Doors that answer themselves are settled first.
    const now0 = Date.now();
    const a0 = game.athens(now0);
    const me = req.snow.charId;
    let carolHostList = [];
    let atMyDoor = [];
    let goalCount = 0;
    let carolDay = false;
    if (me > 0) {
      const [due] = await pool.query(
        `SELECT DISTINCT p.group_id FROM snow_carol_parts p JOIN snow_carol_groups g ON g.id = p.group_id
          WHERE p.character_id = ? AND p.claimed = 0 AND p.done_at IS NOT NULL AND g.season = ?`, [me, req.snow.season]); // answered or not: owed or soon owed
      const [[door]] = await pool.query('SELECT COUNT(*) AS n FROM snow_carol_groups WHERE season = ? AND host = ? AND created_at >= ?',
        [req.snow.season, `c:${me}`, utc(now0 - 30 * 3600e3)]);
      if (due.length || Number(door.n)) {
        carolHostList = await carolHosts();
        if (due.length) await settleGroups(pool, await loadGroups(pool, 'g.id IN (?)', [due.map((r) => r.group_id)]), carolHostList, now0);
        if (Number(door.n)) {
          atMyDoor = await loadGroups(pool, 'g.season = ? AND g.host = ? AND g.created_at >= ?', [req.snow.season, `c:${me}`, utc(now0 - 30 * 3600e3)]);
          await settleGroups(pool, atMyDoor, carolHostList, now0);
        }
      }
      carolDay = (await carolDays()).includes(a0.date);
      if (carolDay) goalCount = await carolGoalCount(req.snow.season, a0);
    }
    const res = await withRow(req.snow, async (s, now, conn) => {
      if (me <= 0) return {};
      const since = Number(s.stats.carol_seen_ms) || now - 864e5;
      s.stats.carol_seen_ms = now;
      const sent = atMyDoor.map((g) => ({ g, st: groupState(g, g.parts.filter((p) => p.done_at).length, now) })).filter((x) => x.st.sentAt != null);
      const names = [...new Set(sent.filter((x) => x.st.sentAt > since).flatMap((x) => x.g.parts.filter((p) => p.done_at && p.name).map((p) => p.name)))];
      const treats = carolHostList.length ? await collectTreats(s, conn, req.snow, carolHostList) : [];
      const goal = carolDay ? claimGoal(s, a0.date, goalCount) : null;
      return { carolers: names, carol_wait: sent.filter((x) => !x.g.answer).length, carol_treats: treats, carol_goal: goal };
    });
    const away = res.made.secs >= AWAY_REPORT_SECS && res.made.amount >= 1
      ? { secs: Math.round(res.made.secs), amount: res.made.amount } : null;
    // Gifts not yet shown: who sent them (null for a secret admirer, never leaked), then marked seen.
    const [inbox] = await pool.query(
      `SELECT gf.id, gf.landed, gf.will, gf.note, IF(gf.secret, NULL, COALESCE(c.name, IF(gf.from_char < 0, 'ΕΣΠΑ', NULL))) AS from_name
         FROM snow_gifts gf LEFT JOIN ${game.CHARS_SQL} c ON c.id = gf.from_char
        WHERE gf.season = ? AND gf.to_char = ? AND gf.seen = 0 ORDER BY gf.id`,
      [req.snow.season, req.snow.charId]
    );
    if (inbox.length) await pool.query('UPDATE snow_gifts SET seen = 1 WHERE id IN (?)', [inbox.map((r) => r.id)]);
    const gifts = inbox.map((r) => ({ from: r.from_name, landed: Number(r.landed), ...(r.will ? { will: true } : {}), ...(r.note ? { note: r.note } : {}) }));
    return send(reply, req.snow, res, { away, gifts, carolers: res.out?.carolers || [], carol_wait: res.out?.carol_wait || 0, carol_treats: res.out?.carol_treats || [], carol_goal: res.out?.carol_goal || null });
  });

  // The grass day: how much grass this player has touched. Never through withRow: the game is
  // closed, so nothing is produced or settled. The sweeps /me runs still run here, or the market's
  // Christmas payout would wait for the 26th.
  const grassPre = { preHandler: [authRequired, async (req, reply) => {
    if (!game.grassNow()) return reply.code(404).send({ error: 'Not found.' });
  }, gate] };
  // grass = every blade ever touched (the board), balance = what is left after the shopping.
  // Small on purpose: the idempotency cache keeps every POST reply. The names and prices of things
  // that never change come with the GET.
  const grassOut = (s) => ({
    grass: game.stat(s, 'grass'), balance: game.stat(s, 'grass') - game.stat(s, 'grass_spent'),
    tool: game.stat(s, 'grass_tool'), touch: game.grassTouch(s), rate: game.grassRate(s),
    crew: game.GRASS_HELPERS.map((h) => ({ owned: game.grassOwned(s, h.id), price: game.grassPrice(s, h) })),
  });
  fastify.get('/api/snow/grass', grassPre, async (req) => {
    await pokerSweep(req.snow.season).catch((e) => req.log.warn({ err: e }, 'poker sweep failed'));
    await marketSweep(req.snow.season).catch((e) => req.log.warn({ err: e }, 'market sweep failed'));
    const [[r]] = await pool.query('SELECT stats FROM snow_game WHERE season = ? AND character_id = ?', [req.snow.season, req.snow.charId]);
    const s = { stats: game.parseStats(r?.stats) };
    game.growGrass(s, Date.now()); // shown, saved by the next POST
    return { ...grassOut(s), tools: game.GRASS_TOOLS, helpers: game.GRASS_HELPERS };
  });
  // { count, buy? }: touches since the last report, then one purchase if they can pay for it:
  // buy = true for the next tool, or a helper's id.
  fastify.post('/api/snow/grass', grassPre, async (req) => pokerTx(async (conn) => {
    const { season, charId } = req.snow;
    const [[r]] = await conn.query('SELECT stats FROM snow_game WHERE season = ? AND character_id = ? FOR UPDATE', [season, charId]);
    const s = { stats: game.parseStats(r.stats) };
    const now = Date.now();
    game.growGrass(s, now);
    const last = s.stats.grass_click_ms;
    const n = game.allowedClicks(req.body?.count, last, now);
    if (n) {
      game.bump(s, 'grass', n * game.grassTouch(s));
      game.bump(s, 'grass_clicks', n);
      game.bump(s, 'grass_play_s', last == null ? 1 : Math.min(game.CLICK_WINDOW_SECS, (now - last) / 1000));
      s.stats.grass_click_ms = now;
      // grass on the 25th also earns the Christmas Day badge, given when the snow is back
      if (game.athens(now).md === '12-25') s.stats.grass_xmas = 1;
    }
    const buy = req.body?.buy;
    const tool = buy === true ? game.GRASS_TOOLS[game.stat(s, 'grass_tool') + 1] : null;
    const helper = game.GRASS_HELPERS.find((h) => h.id === buy);
    const price = tool ? tool.price : helper ? game.grassPrice(s, helper) : Infinity;
    if (game.stat(s, 'grass') - game.stat(s, 'grass_spent') >= price) {
      game.bump(s, 'grass_spent', price);
      if (tool) game.bump(s, 'grass_tool');
      else s.stats.grass_h = { ...s.stats.grass_h, [helper.id]: game.grassOwned(s, helper.id) + 1 };
      await conn.query('INSERT INTO snow_events (season, character_id, kind, ref, amount, at_utc) VALUES (?, ?, ?, ?, ?, ?)',
        [season, charId, tool ? 'grass_tool' : 'grass_helper', (tool || helper).id, price, utc(now)]);
    }
    await conn.query('UPDATE snow_game SET stats = ? WHERE season = ? AND character_id = ?', [JSON.stringify(s.stats), season, charId]);
    return grassOut(s);
  }));
  // Everyone who touched grass, helpers' work up to now included. Same rule as the snow board:
  // one query per 3 s for everybody, hidden and admin characters left out.
  let grassBoard = null;
  fastify.get('/api/snow/grass/board', grassPre, async (req) => {
    const { season, charId } = req.snow;
    if (grassBoard?.season !== season || Date.now() - grassBoard.at >= cacheMs(3000)) {
      const p = grassPlayers(pool, season, Date.now());
      grassBoard = { season, at: Date.now(), p };
      p.catch(() => { grassBoard = null; });
    }
    return { board: (await grassBoard.p).map((x, i) => ({ rank: i + 1, name: x.name, grass: Math.floor(x.grass), tool: x.tool, me: x.id === charId })) };
  });

  // A batch of clicks on the snowball. Clicks feed the Hunger; too many wake the Beast.
  fastify.post('/api/snow/click', pre, async (req, reply) => {
    const res = await withRow(req.snow, (s, now) => {
      if (!s.unlocked) return LOCKED;
      const n = game.allowedClicks(req.body?.count, s.click_ms, now);
      const gain = n * game.perClick(s, now);
      s.balance += gain;
      s.total += gain;
      if (n) game.bump(s, 'clicks', n);
      if (Number(req.body?.count) > 0) s.click_ms = now;
      const beast = game.feedHunger(s, n, now);
      if (beast) s.log('beast');
      return { clicked: n, gain, beast };
    });
    return send(reply, req.snow, res, res.out ? { clicked: res.out.clicked, gain: res.out.gain, beast: res.out.beast } : {});
  });

  // { kind: 'helper', id, count? } | { kind: 'tool' } | { kind: 'upgrade', id }; count is only for helpers, one of BUY_COUNTS
  fastify.post('/api/snow/buy', pre, async (req, reply) => {
    const { kind, id } = req.body || {};
    const count = req.body?.count == null ? 1 : Number(req.body.count);
    if (!game.BUY_COUNTS.includes(count) || (count > 1 && kind !== 'helper')) return reply.code(400).send({ error: 'Unknown amount.' });
    const res = await withRow(req.snow, (s) => {
      if (!s.unlocked) return LOCKED;
      let price;
      if (kind === 'helper' && game.HELPER_IDS.has(id)) price = game.helperPriceN(id, s.helpers[id], count, s);
      else if (kind === 'tool') price = game.nextToolPrice(s.tool);
      else if (kind === 'upgrade' && game.UPGRADE_BY_ID.has(id)) {
        const u = game.UPGRADE_BY_ID.get(id);
        if (s.upgrades.includes(id)) return { fail: { code: 409, error: 'Already bought.' } };
        if (s.helpers[u.helper] < u.at) return { fail: { code: 409, error: `Own ${u.at} of that helper first.` } };
        price = game.upgradePrice(s, u);
      } else return { fail: { code: 400, error: 'Unknown item.' } };
      if (price == null) return { fail: { code: 409, error: 'You already have the best tool.' } };
      if (s.balance < price) return { fail: { code: 409, error: 'Not enough snow for that yet.' } };
      s.balance -= price;
      s.log(kind, kind === 'tool' ? game.TOOLS[s.tool + 1]?.id : id, price);
      if (kind === 'tool') s.tool += 1;
      else if (kind === 'upgrade') s.upgrades.push(id);
      else s.helpers[id] += count;
      return {};
    });
    return send(reply, req.snow, res);
  });

  // A golden snowflake caught: the first one unlocks the game with a starter
  // gift, later ones roll Δώρο / Frenzy / Blood Rush, at most once per cooldown.
  fastify.post('/api/snow/golden', pre, async (req, reply) => {
    const res = await withRow(req.snow, (s, now) => {
      const first = !s.unlocked;
      if (!first && s.since_golden != null && s.since_golden < goldenCooldown(s, now)) return { golden: { kind: 'none' } };
      // Χρυσή Βροχή: flakes every few seconds, so only small Δώρα, never Frenzy/Rush (that would be x7 for the whole event)
      const rain = !first && game.liveActive(s.live, 'golden_rain', now);
      const g = rain
        ? { kind: 'lucky', amount: Math.max(game.LUCKY_MIN, Math.round(game.perSec(s) * game.luckySecs(s) * game.RAIN_LUCKY_SHARE)) }
        : game.rollGolden(s, now, first);
      if (g.amount) { s.balance += g.amount; s.total += g.amount; }
      if (g.until) { s.buff = g.kind; s.buff_until_ms = g.until; }
      s.golden_now = true;
      if (first) { s.unlocked = true; s.tick_ms = now; } else game.bump(s, 'golden');
      s.log(first ? 'unlock' : 'golden', g.kind, g.amount || null);
      return { golden: g };
    });
    const g = res.out?.golden;
    return send(reply, req.snow, res, {
      golden: g ? { kind: g.kind, amount: g.amount || 0, name: game.BUFFS[g.kind]?.name || null, secs: game.BUFFS[g.kind]?.secs || 0 } : null,
    });
  });

  // A goblin caught during Κυνήγι Καλικαντζάρων: the server decides whether it
  // counts (hunt on, under the cap, not too soon after the last), never the client.
  fastify.post('/api/snow/goblin', pre, async (req, reply) => {
    const res = await withRow(req.snow, (s, now) => {
      if (!s.unlocked) return LOCKED;
      const live = s.live;
      if (!game.liveActive(live, 'goblins', now)) return { goblin: { kind: 'none', amount: 0 } };
      if (s.stats.gob_ev !== live.id) { s.stats.gob_ev = live.id; s.stats.gob_n = 0; }
      if (s.stats.gob_n >= game.GOBLIN_CAP || now - (Number(s.stats.gob_ms) || 0) < game.GOBLIN_GAP_MS) return { goblin: { kind: 'none', amount: 0 } };
      const amount = Math.max(game.GOBLIN_MIN, Math.round(game.perSec(s) * game.GOBLIN_SECS));
      s.balance += amount;
      s.total += amount;
      s.stats.gob_n += 1;
      s.stats.gob_ms = now;
      game.bump(s, 'goblins');
      s.log('goblin', live.id, amount);
      return { goblin: { kind: 'caught', amount, left: game.GOBLIN_CAP - s.stats.gob_n } };
    });
    return send(reply, req.snow, res, res.out ? { goblin: res.out.goblin } : {});
  });

  // A red (Hunter) snowflake caught: a coin flip, sharing the golden cooldown.
  fastify.post('/api/snow/hunter', pre, async (req, reply) => {
    const res = await withRow(req.snow, (s, now) => {
      if (!s.unlocked) return LOCKED;
      if (s.since_golden != null && s.since_golden < goldenCooldown(s, now)) return { hunter: { kind: 'none', amount: 0 } };
      const h = game.rollHunter(s);
      s.balance += h.amount;
      if (h.amount > 0) s.total += h.amount;
      game.bump(s, h.kind === 'win' ? 'hunter_wins' : 'hunter_losses');
      s.log('hunter', h.kind, h.amount);
      s.golden_now = true;
      return { hunter: h };
    });
    return send(reply, req.snow, res, res.out ? { hunter: res.out.hunter } : {});
  });

  // A Masquerade breach on the snowball ended: covered up, or helpers hide.
  fastify.post('/api/snow/breach', pre, async (req, reply) => {
    const ok = req.body?.ok === true;
    const res = await withRow(req.snow, (s, now) => {
      if (!s.unlocked) return LOCKED;
      s.log('breach', ok ? 'ok' : 'fail');
      if (ok) game.bump(s, 'breach_ok');
      else {
        game.bump(s, 'breach_fail');
        s.halt_until_ms = Math.max(Number(s.halt_until_ms) || 0, now + game.breachHaltSecs(s) * 1000);
      }
      return {};
    });
    return send(reply, req.snow, res);
  });

  // Advent calendar: one present a day, Dec 1-25.
  fastify.post('/api/snow/advent', pre, async (req, reply) => {
    const res = await withRow(req.snow, (s, now) => {
      if (!s.unlocked) return LOCKED;
      const today = game.adventToday(now);
      if (!today) return { fail: { code: 409, error: 'The advent calendar is closed until next December.' } };
      if (s.stats.advent_last === today) return { fail: { code: 409, error: 'Already opened today. Come back tomorrow.' } };
      const amount = game.adventPresent(s);
      s.balance += amount;
      s.total += amount;
      s.stats.advent_last = today;
      game.bump(s, 'advent_days');
      s.log('advent', today, amount);
      return { amount };
    });
    return send(reply, req.snow, res, res.out ? { present: res.out.amount } : {});
  });

  // Diablerie: give up snow, helpers, upgrades and tools for permanent levels.
  // The season total (the board) is kept. Optional `heir` (a character id): the
  // snow you hold is left to them in a will instead of vanishing, minus the same
  // ΑΑΔΕ cut as a gift (no 10% cap or cooldown: it is everything, once per Diablerie).
  // Lands in their balance only, never their board total.
  fastify.post('/api/snow/diablerie', pre, async (req, reply) => {
    const toAade = req.body?.heir === 'aade'; // the whole pile to the tax office: same loss as no heir, but on the record
    const heir = toAade || req.body?.heir == null || req.body.heir === '' ? null : Number(req.body.heir);
    const note = typeof req.body?.note === 'string' ? req.body.note.trim().slice(0, 200) : ''; // optional message with the will, same column as a gift's comment
    if (heir !== null) {
      if (req.snow.practice || req.snow.admin) return reply.code(403).send({ error: 'Storyteller snow stays with the Storytellers.' });
      if (!Number.isInteger(heir) || (heir <= 0 && heir !== game.THYMIOS.id) || heir === req.snow.charId) return reply.code(400).send({ error: 'Pick someone else.' });
    }
    const res = await withRow(req.snow, async (s, now, conn) => {
      if (!s.unlocked) return LOCKED;
      const next = game.prestigeFor(s.total);
      if (next <= s.prestige) return { fail: { code: 409, error: 'Not enough blood for Diablerie yet.' } };
      let will = null;
      if (heir !== null) {
        const left = Math.floor(s.balance);
        if (left < game.GIFT_MIN) return { fail: { code: 409, error: `You hold too little snow to leave a will (at least ${game.GIFT_MIN}).` } };
        const landed = Math.floor(left * (1 - game.GIFT_TAX));
        const [r] = await conn.query(
          `UPDATE snow_game g JOIN ${game.CHARS_SQL} c ON c.id = g.character_id
              SET g.balance = g.balance + ?
            WHERE g.season = ? AND g.character_id = ? AND g.last_golden_at IS NOT NULL AND ${game.activeSql()}`,
          [landed, req.snow.season, heir]
        );
        if (!r.affectedRows) return { fail: { code: 404, error: 'They have not found the snow game yet.' } };
        await conn.query(
          'INSERT INTO snow_gifts (season, from_char, to_char, amount, landed, secret, will, note, at_utc) VALUES (?, ?, ?, ?, ?, 0, 1, ?, ?)',
          [req.snow.season, req.snow.charId, heir, left, landed, note || null, utc(now)]
        );
        game.bump(s, 'wills');
        s.log('will', heir, left);
        await payAade(conn, req.snow.season, left - landed);
        will = landed;
      } else if (toAade && s.balance >= 1) {
        game.bump(s, 'aade_wills');
        s.log('will', 'aade', Math.floor(s.balance));
        await payAade(conn, req.snow.season, s.balance);
      }
      const keep = game.keepShare(s);
      const helpers = game.parseHelpers(Object.fromEntries(Object.entries(s.helpers).map(([id, n]) => [id, Math.floor(n * keep)])));
      Object.assign(s, {
        prestige: next, blood: s.blood + (next - s.prestige), balance: 0, tool: game.startTool(s), helpers, upgrades: game.keptUpgrades(s),
        buff: null, buff_until_ms: null, hunger: 0, hunger_ms: now, beast_until_ms: null, halt_until_ms: null,
      });
      s.log('diablerie', next, s.total);
      return { will };
    });
    return send(reply, req.snow, res, res.out?.will ? { will: res.out.will } : {});
  });

  // The Blood Bond shop: spend Diablerie levels (blood) on permanent perks.
  fastify.post('/api/snow/perk', pre, async (req, reply) => {
    const perk = game.PERK_BY_ID.get(String(req.body?.id || ''));
    if (!perk) return reply.code(400).send({ error: 'No such perk.' });
    const res = await withRow(req.snow, (s) => {
      if (!s.unlocked) return LOCKED;
      if (!perk.repeat && game.hasPerk(s, perk.id)) return { fail: { code: 409, error: 'Already bonded.' } };
      if (perk.needs && !game.hasPerk(s, perk.needs)) return { fail: { code: 409, error: `Needs ${game.PERK_BY_ID.get(perk.needs).name} first.` } };
      const cost = game.perkCost(s, perk);
      if (s.blood < cost) return { fail: { code: 409, error: 'Not enough blood.' } };
      s.blood -= cost;
      s.perks.push(perk.id);
      s.log('perk', perk.id, cost);
      s.tool = Math.max(s.tool, game.startTool(s)); // a starting tool counts from now
      return {};
    });
    return send(reply, req.snow, res);
  });

  // ── Mike's Casino (services/snowCasino.js) ──
  const casinoDays = async () => casino.parseDays(await getSetting('snow_casino_days', '[]'));
  const casinoOpenOn = (days, now) => days.includes(game.athens(now).date);
  // The open round shows the dealer's first card only. p/pv/dbl = the hand in
  // play, for pages loaded before split existed.
  const bjHands = (t) => t.hands.map((h) => ({ c: h.c, bet: h.bet, dbl: !!h.dbl, done: !!h.done, pv: casino.handValue(h.c), ...(h.x != null ? { x: h.x } : {}) }));
  const bjOut = (raw) => {
    const t = casino.bjTable(raw);
    if (!t) return null;
    const cur = t.hands[t.at];
    return {
      bet: t.bet, dbl: !!cur.dbl, p: cur.c, d: [t.d[0]], pv: casino.handValue(cur.c),
      hands: bjHands(t), at: t.at, phase: t.phase, ins: t.ins, can: { split: casino.canSplit(t), double: casino.canDouble(t) },
    };
  };
  async function casinoView(s, now) {
    const days = await casinoDays();
    const open = casinoOpenOn(days, now);
    const bj = s.stats.bj || null;
    if (!open && !bj) return undefined; // secret until it opens: closed days send nothing at all (user 12-14)
    return { open, birthday: game.athens(now).md === '12-15', bj: bjOut(bj), net: Number(s.stats.casino_net) || 0, min_bet: casino.MIN_BET };
  }
  // The stake has already left balance; the payout comes back, and the net
  // moves total either way (never below 0).
  function casinoSettle(s, gameId, stake, x, payout = stake * x, detail = null) {
    s.balance += payout;
    const t0 = s.total;
    s.total = Math.max(0, s.total + payout - stake);
    s.casino_net += s.total - t0;
    s.stats.casino_net = (Number(s.stats.casino_net) || 0) + (payout - stake);
    game.bump(s, 'casino_bets');
    if (payout - stake > (Number(s.stats.casino_best) || 0)) s.stats.casino_best = payout - stake;
    s.log('casino', gameId, payout - stake);
    s.bets.push([gameId, stake, payout, detail]);
    return { stake, payout, net: payout - stake };
  }

  // Static tables for the casino screen (symbols, pays, the wheel).
  // 404 on a closed day, so nobody finds it early (blackjack needs no tables to finish a hand).
  fastify.get('/api/snow/casino', pre, async (req, reply) => {
    if (!casinoOpenOn(await casinoDays(), Date.now())) return reply.code(404).send({ error: 'Not found.' });
    return {
      min_bet: casino.MIN_BET,
      slots: Object.fromEntries(Object.entries(casino.SLOTS).map(([id, m]) => [id, { ...m, syms: m.syms.map(({ w, ...x }) => x) }])),
      wheel: casino.WHEEL,
      rouse_edge: casino.ROUSE_EDGE,
    };
  });

  // { game: 'slots', machine, bet } | { game: 'roulette', bets: [{ pick, bet }] } | { game: 'wheel', bet }
  // | { game: 'rouse', n, bet } | { game: 'blackjack', action: 'deal', bet } | { game: 'blackjack', action: 'hit'|'stand'|'double' }
  fastify.post('/api/snow/casino', pre, async (req, reply) => {
    const b = req.body || {};
    const days = await casinoDays(); // before withRow: never await the pool while holding its connection
    const res = await withRow(req.snow, (s, now) => {
      if (!s.unlocked) return LOCKED;
      const hand = s.stats.bj || null;
      const fail = (code, error) => ({ fail: { code, error } });
      const midHand = b.game === 'blackjack' && b.action !== 'deal';
      if (!midHand && !casinoOpenOn(days, now)) return fail(404, 'Not found.'); // gives nothing away before the day
      const takeBet = (bet = Number(b.bet)) => {
        if (!Number.isFinite(bet) || bet < casino.MIN_BET) return fail(400, `The smallest bet is ${casino.MIN_BET} snow.`);
        if (bet > s.balance) return fail(409, 'Not enough snow for that bet.');
        s.balance -= bet;
        return { bet };
      };

      if (b.game === 'blackjack') {
        let r = null;
        if (b.action === 'deal') {
          if (hand) return fail(409, 'Finish the hand on the table first.');
          const tk = takeBet(); if (tk.fail) return tk;
          r = casino.bjDeal(tk.bet);
        } else {
          const t = casino.bjTable(hand);
          if (!t) return fail(409, 'No hand on the table.');
          if (!['hit', 'stand', 'double', 'split', 'insure', 'noinsure'].includes(b.action)) return fail(400, 'Unknown move.');
          // playing on while insurance is offered declines it (pages from before insurance existed)
          if (t.phase === 'insure' && !['insure', 'noinsure'].includes(b.action)) {
            const peek = casino.bjAct(t, 'noinsure');
            if (peek.done) r = peek;
          }
          if (!r) {
            const h = t.hands[t.at];
            const ok = { insure: t.phase === 'insure', noinsure: t.phase === 'insure', double: casino.canDouble(t), split: casino.canSplit(t), hit: t.phase === 'play' && !h.aces, stand: t.phase === 'play' };
            if (!ok[b.action]) return fail(409, b.action === 'split' ? 'Only a first pair splits, once.' : b.action === 'double' ? 'You can only double on two cards.' : 'Not now.');
            const extra = b.action === 'insure' ? t.bet / 2 : ['double', 'split'].includes(b.action) ? h.bet : 0;
            if (extra > s.balance) return fail(409, 'Not enough snow for that.');
            s.balance -= extra;
            r = casino.bjAct(t, b.action);
            if (!r) return fail(409, 'Not now.');
          }
        }
        if (!r.done) { s.stats.bj = r.hand; return { casino: { game: 'blackjack' } }; }
        delete s.stats.bj;
        const t = r.hand;
        const first = t.hands[0];
        const set = casinoSettle(s, 'blackjack', r.stake, r.x, r.payout, { hands: bjHands(t), d: t.d, ins: t.ins, x: r.x });
        if (t.hands.length > 1) s.bets.splice(-1, 1, ...casino.bjRows(t)); // a split round logs one bet per hand
        return {
          casino: {
            game: 'blackjack', ...set, x: r.x,
            hand: { p: first.c, d: t.d, dbl: !!first.dbl, pv: casino.handValue(first.c), dv: casino.handValue(t.d), hands: bjHands(t), ins: t.ins, dbj: casino.isBlackjack(t.d) },
          },
        };
      }

      let play;
      if (b.game === 'slots') {
        if (!Object.hasOwn(casino.SLOTS, b.machine)) return fail(400, 'No such machine.');
        play = () => casino.playSlots(b.machine);
      } else if (b.game === 'roulette') {
        // any number of chips on one spin: { bets: [{ pick, bet }] } (or the old single { pick, bet })
        const bets = casino.rouletteBets(b.bets ?? [{ pick: b.pick, bet: b.bet }]);
        if (!bets) return fail(400, `Place your chips on the table, at least ${casino.MIN_BET} snow each.`);
        const t = takeBet(bets.reduce((a, x) => a + x.bet, 0)); if (t.fail) return t;
        const r = casino.playRoulette(bets);
        return { casino: { game: 'roulette', ...r, ...casinoSettle(s, 'roulette', t.bet, r.payout / t.bet, r.payout, { n: r.n, bets: r.bets }) } };
      } else if (b.game === 'wheel') {
        play = () => casino.playWheel();
      } else if (b.game === 'rouse') {
        const n = Number(b.n);
        if (!Number.isInteger(n) || n < 1 || n > 5) return fail(400, 'Throw 1 to 5 dice.');
        play = () => casino.playRouse(n);
      } else return fail(400, 'No such game.');
      const t = takeBet(); if (t.fail) return t;
      const r = play();
      const { x: _x, ...detail } = r;
      if (b.game === 'slots') detail.machine = b.machine; // the game column is VARCHAR(16): "slots_disciplines" did not fit
      return { casino: { game: b.game, ...r, ...casinoSettle(s, b.game, t.bet, r.x, undefined, detail) } };
    });
    return send(reply, req.snow, res, res.out?.casino ? { played: res.out.casino } : {});
  });

  // ── Poker: Texas Hold'em between players (services/snowPoker.js). Each table
  // is one row in snow_poker_tables, locked for every request on it; a request
  // that also touches a player's save locks the table first, then the player.
  // Chips leave your balance when you sit and come back when you stand up (or
  // are stood up: away, broke, or the casino closed); only then does the
  // session's net move your total, as every other game does.
  // The blackjack tables (services/snowBlackjack.js, ids from 101) live beside them in the
  // same table and run through the same helpers: kindOf(id) says which rules a row follows.
  const SVCS = [poker, bjm];
  const kindOf = (id) => {
    for (const svc of SVCS) { const def = svc.TABLES.find((x) => x.id === Number(id)); if (def) return { svc, def }; }
    return null;
  };
  const pokerDef = (id) => kindOf(id)?.def;
  // Lock first, insert only if missing: an INSERT IGNORE that hits the existing
  // row takes a shared lock, and two polls holding it both wait for the
  // exclusive one (a deadlock every few polls at a busy table). The rows are
  // made once at boot, so the insert below is only a fallback.
  const seedTables = () => pool.query('INSERT IGNORE INTO snow_poker_tables (id, state, updated_at) VALUES ?',
    [SVCS.flatMap((svc) => svc.TABLES.map((d) => [d.id, JSON.stringify(svc.newTable(d)), new Date(0)]))]).catch(() => {});
  seedTables();
  async function lockTable(conn, id) {
    const { svc, def } = kindOf(id);
    let [[row]] = await conn.query('SELECT state FROM snow_poker_tables WHERE id = ? FOR UPDATE', [def.id]);
    if (!row) {
      await conn.query('INSERT IGNORE INTO snow_poker_tables (id, state, updated_at) VALUES (?, ?, UTC_TIMESTAMP(3))', [def.id, JSON.stringify(svc.newTable(def))]);
      [[row]] = await conn.query('SELECT state FROM snow_poker_tables WHERE id = ? FOR UPDATE', [def.id]);
    }
    let t = JSON.parse(row.state);
    const seq0 = t.seq;
    // new stakes or a new name take over an empty table; seated players keep theirs until they leave
    if ((t.bb !== def.bb && t.bb !== def.min) || t.name !== def.name) {
      if (!t.seats.some(Boolean)) t = { ...svc.newTable(def), hand_no: t.hand_no || 0, seq: (t.seq || 0) + 1 };
    }
    return { t, svc, seq0, seen0: JSON.stringify(t.seats.map((x) => x && x.seen_ms)) };
  }
  // Pays out a seat that left: straight SQL on the player's row (the table is
  // already locked; their save may be anyone's). Logged as one poker bet.
  async function pokerCashOut(conn, season, tableId, seat, now, svc = poker) {
    const net = seat.stack - seat.buyin;
    await conn.query(
      `UPDATE snow_game SET balance = balance + ?, total = GREATEST(0, total + ?),
              stats = JSON_SET(COALESCE(stats, '{}'),
                '$.casino_net', COALESCE(JSON_VALUE(stats, '$.casino_net'), 0) + ?,
                '$.casino_bets', COALESCE(JSON_VALUE(stats, '$.casino_bets'), 0) + 1,
                '$.casino_best', GREATEST(COALESCE(JSON_VALUE(stats, '$.casino_best'), 0), ?),
                '$.${svc.STAT}', COALESCE(JSON_VALUE(stats, '$.${svc.STAT}'), 0) + ?)
        WHERE season = ? AND character_id = ?`,
      [seat.stack, net, net, net, seat.hands, season, seat.c]
    );
    const detail = { table: tableId, hands: seat.hands, won: seat.won, reason: seat.reason || 'left', minutes: Math.round((now - seat.sat_ms) / 6e3) / 10 };
    await conn.query('INSERT INTO snow_casino_bets (season, character_id, game, stake, payout, net, detail, at_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      [season, seat.c, svc.GAME, seat.buyin, seat.stack, net, JSON.stringify(detail), utc(now)]);
    await conn.query('INSERT INTO snow_events (season, character_id, kind, ref, amount, at_utc) VALUES (?, ?, ?, ?, ?, ?)', [season, seat.c, 'casino', svc.GAME, net, utc(now)]);
    if (seat.sess) {
      await conn.query('UPDATE snow_poker_sessions SET cash_out = ?, hands = ?, reason = ?, left_at = ? WHERE id = ?',
        [seat.stack, seat.hands, seat.reason || 'left', utc(now), seat.sess]);
    }
  }
  // Time passes (snowPoker.tick), finished hands are logged, leavers paid; the row is saved if anything moved.
  async function pokerSave(conn, season, lk, now, open, extraLeft = []) {
    const { ended, left } = lk.svc.tick(lk.t, now, open);
    for (const h of ended) {
      await conn.query(
        `INSERT INTO snow_poker_hands (season, table_id, hand_no, pot, players, board, winners, actions, started_at, ended_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [season, h.table, h.no, h.pot, JSON.stringify(h.players), JSON.stringify(h.board), JSON.stringify(h.winners), JSON.stringify(h.actions), utc(h.started_ms), utc(h.ended_ms)]
      );
    }
    for (const seat of [...extraLeft, ...left]) await pokerCashOut(conn, season, lk.t.id, seat, now, lk.svc);
    const seen = JSON.stringify(lk.t.seats.map((x) => x && x.seen_ms));
    if (lk.t.seq !== lk.seq0 || seen !== lk.seen0) {
      await conn.query('UPDATE snow_poker_tables SET state = ?, updated_at = UTC_TIMESTAMP(3) WHERE id = ?', [JSON.stringify(lk.t), lk.t.id]);
    }
  }
  // a deadlock or lock wait rolls everything back, so the whole request can simply run again
  async function pokerTx(fn, tries = 3) {
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      const out = await fn(conn);
      await conn.commit();
      return out;
    } catch (e) {
      await conn.rollback().catch(() => {});
      if (tries > 1 && (e.errno === 1213 || e.errno === 1205)) return pokerTx(fn, tries - 1);
      throw e;
    } finally { conn.release(); }
  }
  // the table you sit at, if any (a plain read: only to route you there and to let you leave after closing)
  async function mySeat(charId) {
    const [rows] = await pool.query('SELECT id, state FROM snow_poker_tables');
    for (const r of rows) if (JSON.parse(r.state).seats.some((x) => x && x.c === charId)) return r.id;
    return null;
  }
  const seatName = async (ids) => {
    if (ids.practice) return 'Storyteller';
    if (ids.charId === game.THYMIOS.id) return game.THYMIOS.name;
    const [[c]] = await pool.query('SELECT name FROM characters WHERE id = ?', [ids.charId]);
    return c?.name || 'Kindred';
  };

  // ── The shared roulette (services/snowRoulette.js): one row, locked per request
  // (table first, then the player, as poker). Stakes left the balance at the bet;
  // at settle each payout is plain SQL on the player's row, except the player whose
  // own request is running (their row is held, so it is paid on the in-memory save).
  pool.query('INSERT IGNORE INTO snow_poker_tables (id, state, updated_at) VALUES (?, ?, ?)', [roulette.ID, JSON.stringify(roulette.newTable()), new Date(0)]).catch(() => {});
  async function lockRoulette(conn) {
    const read = async () => (await conn.query('SELECT state FROM snow_poker_tables WHERE id = ? FOR UPDATE', [roulette.ID]))[0][0];
    let row = await read();
    if (!row) {
      await conn.query('INSERT IGNORE INTO snow_poker_tables (id, state, updated_at) VALUES (?, ?, UTC_TIMESTAMP(3))', [roulette.ID, JSON.stringify(roulette.newTable())]);
      row = await read();
    }
    const t = roulette.load(row.state);
    return { t, seq0: t.seq };
  }
  const readRoulette = async () => {
    const [[row]] = await pool.query('SELECT state FROM snow_poker_tables WHERE id = ?', [roulette.ID]);
    return row ? roulette.load(row.state) : roulette.newTable();
  };
  async function roulettePay(conn, t, r, now) {
    await conn.query(
      `UPDATE snow_game SET balance = balance + ?, total = GREATEST(0, total + ?),
              stats = JSON_SET(COALESCE(stats, '{}'),
                '$.casino_net', COALESCE(JSON_VALUE(stats, '$.casino_net'), 0) + ?,
                '$.casino_bets', COALESCE(JSON_VALUE(stats, '$.casino_bets'), 0) + 1,
                '$.casino_best', GREATEST(COALESCE(JSON_VALUE(stats, '$.casino_best'), 0), ?))
        WHERE season = ? AND character_id = ?`,
      [r.payout, r.net, r.net, r.net, t.season, r.c]
    );
    await conn.query('INSERT INTO snow_casino_bets (season, character_id, game, stake, payout, net, detail, at_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      [t.season, r.c, 'roulette', r.stake, r.payout, r.net, JSON.stringify({ n: t.n, round: t.round, bets: r.bets }), utc(now)]);
    await conn.query('INSERT INTO snow_events (season, character_id, kind, ref, amount, at_utc) VALUES (?, ?, ?, ?, ?, ?)', [t.season, r.c, 'casino', 'roulette', r.net, utc(now)]);
  }
  async function rouletteSave(conn, lk, now) {
    for (const r of roulette.tick(lk.t, now)) await roulettePay(conn, lk.t, r, now);
    if (lk.t.seq !== lk.seq0) await conn.query('UPDATE snow_poker_tables SET state = ?, updated_at = UTC_TIMESTAMP(3) WHERE id = ?', [JSON.stringify(lk.t), roulette.ID]);
  }
  // a round nobody is watching still ends and pays (every player's /me calls this, at most every 30 s)
  async function rouletteSweep() {
    if (!roulette.due(await readRoulette(), Date.now())) return;
    await pokerTx(async (conn) => { const lk = await lockRoulette(conn); await rouletteSave(conn, lk, Date.now()); });
  }

  // The table as you see it. ?gs=1 also returns your save (after a payout, for the balance).
  fastify.get('/api/snow/roulette', pre, async (req, reply) => {
    let t = await readRoulette();
    const open = casinoOpenOn(await casinoDays(), Date.now());
    if (!open && (t.phase === 'idle' || t.phase === 'result' || !Object.keys(t.bets).length)) return reply.code(404).send({ error: 'Not found.' });
    if (roulette.due(t, Date.now())) {
      t = await pokerTx(async (conn) => { const lk = await lockRoulette(conn); await rouletteSave(conn, lk, Date.now()); return lk.t; });
    }
    const out = { roulette: roulette.view(t, req.snow.charId, Date.now()) };
    if (!req.query?.gs) return out;
    const r = await withRow(req.snow, () => {});
    return { ...(await view(req.snow, r.s, r.now)), ...out };
  });

  // The last round ended while you were away: pay it first (yours in memory, the others in SQL).
  async function rouletteSettleDue(lk, s, now, conn, charId) {
    for (const r of roulette.tick(lk.t, now)) {
      if (r.c === charId) casinoSettle(s, 'roulette', r.stake, null, r.payout, { n: lk.t.n, round: lk.t.round, bets: r.bets });
      else await roulettePay(conn, lk.t, r, now);
    }
  }
  const rouletteSaveState = (conn, t) => conn.query('UPDATE snow_poker_tables SET state = ?, updated_at = UTC_TIMESTAMP(3) WHERE id = ?', [JSON.stringify(t), roulette.ID]);

  // { bets: [{ pick, bet }] }: chips on the table for this round; the stake leaves your balance now.
  // { action: 'cancel' }: take all your chips back, while betting is still open.
  fastify.post('/api/snow/roulette', pre, async (req, reply) => {
    const cancel = req.body?.action === 'cancel';
    if (!cancel && !casinoOpenOn(await casinoDays(), Date.now())) return reply.code(404).send({ error: 'Not found.' });
    const list = cancel ? null : casino.rouletteBets(req.body?.bets);
    if (!cancel && !list) return reply.code(400).send({ error: `Place your chips on the table, at least ${casino.MIN_BET} snow each.` });
    const name = cancel ? '' : await seatName(req.snow);
    let lk = null;
    const res = await withRow(req.snow, async (s, now, conn) => {
      if (!s.unlocked) return LOCKED;
      await rouletteSettleDue(lk, s, now, conn, req.snow.charId);
      if (cancel) {
        const back = roulette.cancel(lk.t, req.snow.charId, now);
        if (!back) return { fail: { code: 409, error: 'No chips to take back: the ball may already be thrown.' } };
        s.balance += back;
        s.log('roulette_cancel', lk.t.round, back);
      } else {
        const stake = list.reduce((a, x) => a + x.bet, 0);
        if (stake > s.balance) return { fail: { code: 409, error: 'Not enough snow for that bet.' } };
        const err = roulette.place(lk.t, req.snow.charId, name, list, now, req.snow.season);
        if (err) return { fail: { code: 409, error: err } };
        s.balance -= stake;
        s.log('roulette_bet', lk.t.round, stake);
      }
      await rouletteSaveState(conn, lk.t);
      return {};
    }, { before: async (conn) => { lk = await lockRoulette(conn); return lk; } });
    if (res.fail) return send(reply, req.snow, res);
    return { ...(await view(req.snow, res.s, res.now)), roulette: roulette.view(lk.t, req.snow.charId, res.now) };
  });

  // Nobody polling a table (everyone closed the tab, or the casino shut) must
  // not strand chips on it: any player's /me moves quiet tables on, at most
  // every 30 s per process, which stands up the absent and pays them out.
  let sweptAt = 0;
  async function pokerSweep(season) {
    if (Date.now() - sweptAt < 30_000) return;
    sweptAt = Date.now();
    await rouletteSweep();
    const [rows] = await pool.query(
      "SELECT id FROM snow_poker_tables WHERE updated_at < UTC_TIMESTAMP(3) - INTERVAL 20 SECOND AND state LIKE '%\"c\":%'");
    if (!rows.length) return;
    const open = casinoOpenOn(await casinoDays(), Date.now());
    for (const r of rows) {
      if (!pokerDef(r.id)) continue;
      await pokerTx(async (conn) => { const lk = await lockTable(conn, r.id); await pokerSave(conn, season, lk, Date.now(), open); });
    }
  }

  // The same routes serve both kinds: /api/snow/poker (Hold'em) and /api/snow/bj (blackjack
  // tables); the table's view comes back under `key`. One table at a time, of either kind.
  const tableRoutes = (base, svc, key) => {
  const mine = (id) => kindOf(id)?.svc === svc;
  // the lobby: every table, how full, and where you sit
  fastify.get(base, pre, async (req, reply) => {
    const open = casinoOpenOn(await casinoDays(), Date.now());
    const seatAt = await mySeat(req.snow.charId);
    const at = mine(seatAt) ? seatAt : null;
    if (!open && !at) return reply.code(404).send({ error: 'Not found.' });
    const [rows] = await pool.query('SELECT id, state FROM snow_poker_tables');
    const by = Object.fromEntries(rows.map((r) => [r.id, JSON.parse(r.state)]));
    return {
      open, at, elsewhere: seatAt && !at ? seatAt : null, seats: svc.SEATS,
      ...(svc === poker ? { min_buyin_bb: poker.MIN_BUYIN_BB } : { min_buyin: bjm.MIN_BUYIN }),
      tables: svc.TABLES.map((d) => ({ id: d.id, name: d.name, bb: d.bb, min: d.min, players: (by[d.id]?.seats || []).filter(Boolean).length })),
    };
  });

  // one table as you may see it; every poll moves time on (timeouts, next hand)
  fastify.get(`${base}/:id`, pre, async (req, reply) => {
    if (!mine(req.params.id)) return reply.code(404).send({ error: 'Not found.' });
    const open = casinoOpenOn(await casinoDays(), Date.now());
    if (!open && (await mySeat(req.snow.charId)) !== Number(req.params.id)) return reply.code(404).send({ error: 'Not found.' });
    return pokerTx(async (conn) => {
      const now = Date.now();
      const lk = await lockTable(conn, req.params.id);
      const me = lk.t.seats.find((x) => x && x.c === req.snow.charId);
      if (me) me.seen_ms = now;
      await pokerSave(conn, req.snow.season, lk, now, open);
      return svc.view(lk.t, req.snow.charId, now);
    });
  });

  // { action: 'sit', seat, buy_in } | { action: 'leave' } | { action: fold|check|call|raise|allin, to, seq }
  fastify.post(`${base}/:id`, pre, async (req, reply) => {
    if (!mine(req.params.id)) return reply.code(404).send({ error: 'Not found.' });
    const b = req.body || {};
    const open = casinoOpenOn(await casinoDays(), Date.now());
    const tableId = Number(req.params.id);
    if (b.action === 'sit') {
      if (!open) return reply.code(404).send({ error: 'Not found.' });
      const elsewhere = await mySeat(req.snow.charId);
      if (elsewhere && elsewhere !== tableId) return reply.code(409).send({ error: 'Stand up from your other table first.' });
      const name = await seatName(req.snow);
      let lk = null;
      const res = await withRow(req.snow, async (s, now, conn) => {
        if (!s.unlocked) return LOCKED;
        const buy = Math.floor(Number(b.buy_in));
        if (!Number.isFinite(buy) || buy > s.balance) return { fail: { code: 409, error: 'Not enough snow for that buy-in.' } };
        const [r] = await conn.query('INSERT INTO snow_poker_sessions (season, table_id, character_id, buy_in, sat_at) VALUES (?, ?, ?, ?, ?)',
          [req.snow.season, tableId, req.snow.charId, buy, utc(now)]);
        const err = svc.sit(lk.t, Number(b.seat), { c: req.snow.charId, name, stack: buy, sess: r.insertId }, now);
        if (err) return { fail: { code: 409, error: err } };
        s.balance -= buy;
        s.log('poker_sit', tableId, buy);
        await pokerSave(conn, req.snow.season, lk, now, open);
        return {};
      }, { before: async (conn) => { lk = await lockTable(conn, tableId); return lk; } });
      if (res.fail) return send(reply, req.snow, res);
      return { ...(await view(req.snow, res.s, res.now)), [key]: svc.view(lk.t, req.snow.charId, res.now) };
    }
    const out = await pokerTx(async (conn) => {
      const now = Date.now();
      const lk = await lockTable(conn, tableId);
      const i = lk.t.seats.findIndex((x) => x && x.c === req.snow.charId);
      if (i < 0) return { code: 409, error: 'You are not at this table.' };
      lk.t.seats[i].seen_ms = now;
      if (b.action === 'leave') {
        const seat = svc.stand(lk.t, i, now);
        if (!seat) return { code: 409, error: 'Finish the round first.', view: svc.view(lk.t, req.snow.charId, now) };
        await pokerSave(conn, req.snow.season, lk, now, open, [{ ...seat, reason: 'left' }]);
        return { view: svc.view(lk.t, req.snow.charId, now), left: { stack: seat.stack, net: seat.stack - seat.buyin } };
      }
      if (b.action === 'back') { lk.t.seats[i].out = false; lk.t.seats[i].idle = 0; lk.t.seq++; }
      else {
        if (!svc.SEQ_FREE.includes(b.action) && Number(b.seq) !== lk.t.seq) return { code: 409, error: 'The table moved on. Look again.', view: svc.view(lk.t, req.snow.charId, now) };
        const err = svc.act(lk.t, i, { type: b.action, to: b.to, amount: b.amount }, now);
        if (err) return { code: 409, error: err, view: svc.view(lk.t, req.snow.charId, now) };
      }
      await pokerSave(conn, req.snow.season, lk, now, open);
      return { view: svc.view(lk.t, req.snow.charId, now) };
    });
    if (out.code) return reply.code(out.code).send({ error: out.error, [key]: out.view });
    if (out.left) {
      const r = await withRow(req.snow, () => {}); // a fresh save: the chips are back in your balance
      return { ...(await view(req.snow, r.s, r.now)), [key]: out.view, left: out.left };
    }
    return { [key]: out.view };
  });
  };
  tableRoutes('/api/snow/poker', poker, 'poker');
  tableRoutes('/api/snow/bj', bjm, 'table');

  // Admin > Snow and the admin Calendar both edit these lists (Athens dates):
  // Mike's Casino days, Κάλαντα days and Κατάβαση days.
  const dayRoutes = (path, key, dflt = '[]') => {
    fastify.get(`/api/admin/snow/${path}`, adminOnly, async () => ({ days: casino.parseDays(await getSetting(key, dflt)) }));
    fastify.post(`/api/admin/snow/${path}`, adminOnly, async (req, reply) => {
      const days = req.body?.days;
      if (!Array.isArray(days) || days.length > 400) return reply.code(400).send({ error: 'Send a list of dates.' });
      const clean = casino.parseDays(JSON.stringify(days));
      if (clean.length !== new Set(days).size) return reply.code(400).send({ error: 'Dates must look like 2026-12-15.' });
      await setSetting(key, JSON.stringify(clean));
      return { days: clean };
    });
  };
  dayRoutes('casino-days', 'snow_casino_days');
  dayRoutes('carol-days', 'snow_carol_days');
  dayRoutes('ski-days', 'snow_ski_days', ski.DEFAULT_DAYS);

  // ── Κατάβαση στην Πάρνηθα (services/snowSki.js) ──
  const skiDays = async () => casino.parseDays(await getSetting('snow_ski_days', ski.DEFAULT_DAYS));
  // Everyone's longest run, one query per 3 s for everybody (like the grass board).
  let skiBoard = null;
  const skiRows = (season) => {
    if (skiBoard?.season !== season || Date.now() - skiBoard.at >= cacheMs(3000)) {
      const p = skiPlayers(pool, season);
      skiBoard = { season, at: Date.now(), p };
      p.catch(() => { skiBoard = null; });
    }
    return skiBoard.p;
  };
  const skiInfo = async (ids, stats, date) => ({
    seed: ski.seedFor(date), speed: ski.SPEED, sun: ski.SUN, stop: ski.STOP, digit_gap: ski.DIGIT_GAP, pay: ski.PAY_MIN, paid_runs: ski.PAID_RUNS,
    power: ski.POWER, cousin: ski.COUSIN, score: ski.SCORE, podium: ski.PODIUM_MIN,
    paid_left: Math.max(0, ski.PAID_RUNS - (stats.ski?.day === date ? Number(stats.ski.paid) || 0 : 0)),
    mine: { ...Object.fromEntries(['best', 'score', 'rodia', 'combo', 'runs'].map((k) => [k, Number(stats.ski?.[k]) || 0])), last: Array.isArray(stats.ski?.last) ? stats.ski.last : [] },
    board: (await skiRows(ids.season)).map((x) => ({ name: x.name, best: x.best, score: x.score, me: x.id === ids.charId })), // by distance; the front sorts it by score too
  });
  fastify.get('/api/snow/ski', pre, async (req, reply) => {
    const { date } = game.athens(Date.now());
    if (!(await skiDays()).includes(date)) return reply.code(404).send({ error: 'Not found.' });
    const [[r]] = await pool.query('SELECT stats FROM snow_game WHERE season = ? AND character_id = ?', [req.snow.season, req.snow.charId]);
    return skiInfo(req.snow, game.parseStats(r?.stats), date);
  });
  // { action: 'start' } | { action: 'finish', run, m, gates, score, rodia, combo } (gates: how many of 2, 0, 2, 7)
  fastify.post('/api/snow/ski', pre, async (req, reply) => {
    const b = req.body || {};
    if (!['start', 'finish'].includes(b.action)) return reply.code(400).send({ error: 'Unknown action.' });
    const days = await skiDays(); // before withRow: never await the pool while holding its connection
    const res = await withRow(req.snow, (s, now) => {
      const fail = (code, error) => ({ fail: { code, error } });
      if (b.action === 'start') {
        if (!days.includes(game.athens(now).date)) return fail(404, 'Not found.');
        const run = { id: crypto.randomBytes(6).toString('hex'), at: now };
        s.stats.ski_run = run; // a run left halfway is simply replaced
        return { reply: { run: run.id } };
      }
      const run = s.stats.ski_run;
      if (!run || run.id !== b.run) return fail(409, 'Αυτή η κατάβαση τελείωσε. Πάμε άλλη μία.');
      const j = ski.judge(b, now - run.at);
      if (!j) return fail(400, 'Αυτή η κατάβαση δεν βγαίνει. Πάμε άλλη μία.');
      delete s.stats.ski_run;
      const day = game.athens(run.at).date; // a run that crosses midnight counts for the night it started
      const k = ski.record(s.stats, day);
      const paid = days.includes(day) && k.paid < ski.PAID_RUNS;
      const rw = paid ? ski.reward(j, game.perSec(s)) : { minutes: 0, amount: 0 };
      if (paid) k.paid += 1;
      const records = ski.keep(k, j);
      s.balance += rw.amount;
      s.total += rw.amount;
      s.log('ski', `${j.m}${j.beat ? ':beat' : ''}`, rw.amount);
      return { reply: { result: { m: j.m, gates: j.gates, all_gates: j.allGates, beat: j.beat, score: j.score, rodia: j.rodia, combo: j.combo, records, paid, minutes: rw.minutes, amount: rw.amount } } };
    });
    if (!res.fail && b.action === 'finish') skiBoard = null;
    return send(reply, req.snow, res, res.fail ? {} : { ...res.out.reply, ski_info: await skiInfo(req.snow, res.s.stats, game.athens(res.now).date) });
  });

  // ── Κάλαντα (services/snowCarols.js) ──
  // Redesigned 12-22 as a παρέα: a performance (snow_carol_groups) at a door, up to four
  // parts (snow_carol_parts), each played by one caroller whenever they like. Solo = a
  // παρέα of one, sent the moment its song ends. A παρέα is sent when all four parts
  // are in, when its leader sends it, or by itself OPEN_MS after it opened (groupState:
  // nothing writes that moment, everyone reads it the same way). The host answers; an
  // NPC door, or a host who hasn't answered AUTO_MS after, answers by itself
  // (settleGroups, written by whoever reads the group first). Treats are written onto
  // the parts and each caroller collects their own inside their own withRow
  // (collectTreats: on /me, on /carols actions): no request ever writes another
  // player's snow_game row. Lock order: the player's row, then the group/part rows.
  const carolDays = async () => casino.parseDays(await getSetting('snow_carol_days', '[]'));
  // The doors: EVERY active player character and every public NPC (user 12-16:
  // "go to all of them"), each placed where they live: the divisions they own
  // first (owners have a haven and its own song), then where they are a guest or
  // a resident; no place = just "Αθήνα". Abatons are nobody's haven. `res`
  // (Resources dots) and `user_id` stay on the server (doorOut strips them).
  const NPC_OK = (n) => `COALESCE(${n}.is_hidden, 0) = 0 AND COALESCE(${n}.is_deceased, 0) = 0 AND COALESCE(${n}.is_left, 0) = 0
    AND COALESCE(${n}.is_missing, 0) = 0 AND COALESCE(${n}.is_exiled, 0) = 0 AND COALESCE(${n}.is_called, 0) = 0 AND COALESCE(${n}.is_disabled, 0) = 0`;
  let carolHostCache = { at: 0, p: null };
  function carolHosts() {
    if (carolHostCache.p && Date.now() - carolHostCache.at < cacheMs(30000)) return carolHostCache.p;
    const p = Promise.all([
      pool.query(`SELECT c.id, c.name, c.clan, c.user_id, c.sheet FROM characters c WHERE ${game.activeSql('c')} AND TRIM(c.name) <> '' ORDER BY c.name`),
      pool.query(`SELECT n.id, n.name, n.clan, n.sheet FROM npcs n WHERE ${NPC_OK('n')} AND TRIM(n.name) <> '' ORDER BY n.name`),
      pool.query(
        `SELECT division, owner_character_id AS cid, owner_npc_id AS nid, 0 AS how FROM domain_claims WHERE COALESCE(is_abaton, 0) = 0
         UNION ALL SELECT division, character_id, npc_id, 1 FROM domain_guests
         UNION ALL SELECT division, character_id, npc_id, 2 FROM domain_residents`
      ),
    ]).then(([[chars], [npcs], [places]]) => {
      const where = new Map();
      for (const r of places) {
        const key = r.cid ? `c:${r.cid}` : r.nid ? `n:${r.nid}` : null;
        if (!key) continue;
        if (!where.has(key)) where.set(key, []);
        where.get(key).push({ division: Number(r.division), how: Number(r.how) });
      }
      const door = (key, base) => {
        const at = (where.get(key) || []).sort((x, y) => x.how - y.how || x.division - y.division);
        return { ...base, key, divisions: [...new Set(at.map((x) => x.division))], owner: at.some((x) => x.how === 0) };
      };
      return [
        ...chars.map((c) => door(`c:${c.id}`, { char_id: c.id, user_id: c.user_id, name: c.name, clan: c.clan || null, avatar: `users/${c.user_id}`, npc: false, res: carols.resourcesOf(c.sheet) })),
        ...npcs.map((n) => door(`n:${n.id}`, { char_id: null, user_id: null, name: n.name, clan: n.clan || null, avatar: `npcs/${n.id}`, npc: true, res: carols.resourcesOf(n.sheet, true) })),
      ];
    });
    carolHostCache = { at: Date.now(), p };
    p.catch(() => { carolHostCache = { at: 0, p: null }; });
    return p;
  }
  const doorOut = ({ res: _r, char_id: _c, user_id: _u, ...h }) => h;
  const msOf = (d) => (d == null ? null : new Date(d).getTime());
  const RESERVE_MS = 10 * 60e3; // a part taken but never played is free again after this long
  // One snow_carol_runs row (written by withRow): a finished song, or with no `done` one that was started and left.
  const carolRow = (run, hostName, done = {}) => ({
    host: String(run.host || '').slice(0, 32), host_name: hostName ? String(hostName).slice(0, 191) : null, song: String(run.song).slice(0, 40),
    speed: Number(run.speed) || 0, part: run.part || 'melody', group_id: run.group || null, practice: run.practice ? 1 : 0,
    grade: null, hits: 0, tiles: 0, encore: 0, score: 0, perfect: 0, reward: 0,
    first_treat: 0, again: 0, orn_new: 0, expired: 0, started_at: run.at, ended_at: null, ...done,
  });
  // A haven owner's own song (services/snowCarols.js hostSong), titled without an article before the name.
  const ownSong = (h) => (h.owner ? { id: `h:${h.key}`, title: `Κάλαντα για ${h.name}` } : null);
  const songAt = (host, id) => (host && id === `h:${host.key}` && host.owner ? carols.hostSong(host.key, host.clan) : carols.SONG_BY_ID.get(id) || null);
  const songTitle = (id, hosts) => {
    if (String(id).startsWith('h:')) return `Κάλαντα για ${hosts.find((h) => h.key === String(id).slice(2))?.name || '...'}`;
    return carols.SONG_BY_ID.get(id)?.title || String(id);
  };
  const carolNight = (s, night) => {
    if (s.stats.carol_night === night) return;
    Object.assign(s.stats, { carol_night: night, carol_paid_s: 0, carol_hosts: [], carol_best: 0, carol_host_n: 0 });
  };

  // A παρέα's state at `now`: sentAt (when it went to the host: delivered_at, or
  // OPEN_MS after it opened if anyone had sung by then), open (still takes voices).
  function groupState(g, done, now) {
    const created = msOf(g.created_at);
    const sentAt = msOf(g.delivered_at) ?? (done > 0 && now >= created + carols.OPEN_MS ? created + carols.OPEN_MS : null);
    return { sentAt, open: sentAt == null && !g.answer && now < created + carols.OPEN_MS };
  }
  const accOf = (done) => (done.length ? done.reduce((t, p) => t + (p.tiles ? p.hits / p.tiles : 0), 0) / done.length : 0);
  // What the door said: the host's chosen line, or (a door that answered itself) a line in the
  // host's voice by how it went; the treat's name by the host's band. Seeded by the group: never changes.
  const AUTO_GRADE = { shut: 'F', open: 'C', encore: 'S' };
  function answerText(g, host) {
    if (!g.answer) return null;
    if (g.answered_by === 'host') return carols.HOST_LINES[g.answer]?.[g.line] || '';
    return carols.doorLine(g.host_name || host?.name || '...', host?.clan, AUTO_GRADE[g.answer] || 'C', carols.seeded(`line:${g.id}`));
  }
  const treatName = (g, host) => (g.answer && g.answer !== 'shut' ? carols.treatFor(host?.res ?? 0, carols.seeded(`treat:${g.id}`)) : null);

  // Groups with their parts (q = the pool, or a transaction's connection: plain reads, no locks).
  // DATETIME(3) columns are written in UTC (utc()); read back as ISO strings with a Z, never through the driver's local time
  const isoOf = (col) => `DATE_FORMAT(${col}, '%Y-%m-%dT%H:%i:%s.%fZ')`;
  const GROUP_COLS = `g.id, g.season, g.night, g.host, g.host_name, g.song, g.speed, g.leader, g.solo, ${isoOf('g.created_at')} AS created_at,
    ${isoOf('g.delivered_at')} AS delivered_at, g.answer, g.line, g.answered_by, ${isoOf('g.answered_at')} AS answered_at, g.acc, g.members`;
  async function loadGroups(q, where, args) {
    const [groups] = await q.query(`SELECT ${GROUP_COLS} FROM snow_carol_groups g WHERE ${where} ORDER BY g.id`, args);
    if (!groups.length) return [];
    const [parts] = await q.query(
      `SELECT p.id, p.group_id, p.part, p.character_id, p.run_id, p.speed, p.seed, ${isoOf('p.reserved_at')} AS reserved_at, ${isoOf('p.done_at')} AS done_at, p.grade, p.hits, p.tiles,
              p.encore, p.score, p.mask, p.treat_s, p.treat, p.claimed, c.name
         FROM snow_carol_parts p LEFT JOIN ${game.CHARS_SQL} c ON c.id = p.character_id WHERE p.group_id IN (?) ORDER BY p.id`,
      [groups.map((g) => g.id)]);
    for (const g of groups) g.parts = parts.filter((p) => Number(p.group_id) === Number(g.id));
    return groups;
  }
  // Doors that answer themselves: an NPC (or a door no longer there) as soon as the παρέα
  // is sent, a player who hasn't answered within AUTO_MS. Conditional: written once.
  async function settleGroups(q, groups, hosts, now) {
    for (const g of groups) {
      if (g.answer) continue;
      const done = g.parts.filter((p) => p.done_at);
      const st = groupState(g, done.length, now);
      if (st.sentAt == null) continue;
      const host = hosts.find((h) => h.key === g.host);
      if (host && !host.npc && now < st.sentAt + carols.AUTO_MS) continue;
      const acc = accOf(done);
      const a = carols.autoAnswer(acc, g.id);
      const [r] = await q.query(
        `UPDATE snow_carol_groups SET delivered_at = COALESCE(delivered_at, ?), answer = ?, line = ?, answered_by = 'auto', answered_at = ?, acc = ?, members = ?
          WHERE id = ? AND answer IS NULL`, [utc(st.sentAt), a.answer, a.line, utc(now), acc, done.length, g.id]);
      if (!r.affectedRows) continue;
      const secs = carols.treatSecs(a.answer, host?.res ?? 0, done.length);
      await q.query('UPDATE snow_carol_parts SET treat_s = ? WHERE group_id = ? AND done_at IS NOT NULL', [secs, g.id]);
      Object.assign(g, { delivered_at: g.delivered_at || new Date(st.sentAt), answer: a.answer, line: a.line, answered_by: 'auto', answered_at: new Date(now), acc, members: done.length });
      for (const p of done) p.treat_s = secs;
    }
  }
  // A group as a player sees it. Never the Resources; names only.
  function groupView(g, hosts, me, now) {
    const done = g.parts.filter((p) => p.done_at);
    const st = groupState(g, done.length, now);
    const host = hosts.find((h) => h.key === g.host);
    const held = g.parts.filter((p) => p.done_at || now - msOf(p.reserved_at) < RESERVE_MS);
    const mine = g.parts.find((p) => p.character_id === me);
    return {
      id: Number(g.id),
      host: host ? doorOut(host) : { key: g.host, name: g.host_name },
      song: { id: g.song, title: songTitle(g.song, hosts) },
      speed: Number(g.speed),
      solo: !!g.solo,
      leader: g.leader === me,
      status: g.answer ? 'answered' : st.sentAt != null ? 'sent' : st.open ? 'open' : 'gone',
      closes_ms: st.open ? msOf(g.created_at) + carols.OPEN_MS : null,
      sent_ms: st.sentAt,
      auto_ms: st.sentAt != null && !g.answer && host && !host.npc ? st.sentAt + carols.AUTO_MS : null,
      parts: carols.PART_IDS.map((id) => {
        const p = held.find((x) => x.part === id);
        return p ? { part: id, name: p.name || (p.character_id < 0 ? 'ST' : '...'), done: !!p.done_at, grade: p.grade || null, me: p.character_id === me }
          : { part: id, name: null, done: false, grade: null, me: false };
      }),
      answer: g.answer || null,
      line: answerText(g, host),
      by: g.answered_by || null,
      treat: treatName(g, host),
      my_part: mine?.part || null,
      my_treat: mine ? Number(mine.treat) || 0 : 0,
      claimed: !!mine?.claimed,
    };
  }
  // The door's treats owed to this caroller (answered παρέες, parts not yet collected), paid into
  // their own save. Treats of tonight count against tonight's cap; an older night's are paid in full.
  async function collectTreats(s, conn, ids, hosts) {
    const [rows] = await conn.query(
      `SELECT p.id, p.treat_s, g.id AS gid, g.night, g.host, g.host_name, g.answer, g.line, g.answered_by, g.acc, g.song
         FROM snow_carol_parts p JOIN snow_carol_groups g ON g.id = p.group_id
        WHERE p.character_id = ? AND p.claimed = 0 AND p.done_at IS NOT NULL AND g.answer IS NOT NULL AND g.season = ?
        ORDER BY p.id FOR UPDATE`, [ids.charId, ids.season]);
    const out = [];
    for (const r of rows) {
      const secs = Number(r.treat_s) || 0;
      const tonight = r.night === s.stats.carol_night;
      const rw = secs > 0 ? carols.capped(game.perSec(s), secs, tonight ? s.stats.carol_paid_s : 0, 100) : { secs: 0, amount: 0 };
      if (tonight) s.stats.carol_paid_s = (Number(s.stats.carol_paid_s) || 0) + rw.secs;
      await conn.query('UPDATE snow_carol_parts SET claimed = 1, treat = ? WHERE id = ?', [rw.amount, r.id]);
      if (rw.amount > 0) {
        s.balance += rw.amount;
        s.total += rw.amount;
        s.log('carol_treat', r.host, rw.amount);
      }
      const host = hosts.find((h) => h.key === r.host);
      out.push({ group: Number(r.gid), host: r.host_name, answer: r.answer, line: answerText({ ...r, id: r.gid }, host), treat: treatName({ ...r, id: r.gid }, host), amount: rw.amount, by: r.answered_by });
    }
    return out;
  }
  // The city's Christmas tree: songs sung tonight by active players (C or better, no practice).
  let carolGoalCache = { at: 0, key: '', p: null };
  function carolGoalCount(season, a) {
    if (carolGoalCache.p && carolGoalCache.key === `${season}|${a.date}` && Date.now() - carolGoalCache.at < cacheMs(10000)) return carolGoalCache.p;
    const p = pool.query(
      `SELECT COUNT(*) AS n FROM snow_carol_runs r JOIN ${game.CHARS_SQL} c ON c.id = r.character_id
        WHERE r.season = ? AND r.practice = 0 AND r.grade IN (?) AND r.ended_at >= ? AND ${game.activeSql()}`,
      [season, carols.GOAL_GRADES, utc(a.dayStart)]).then(([[r]]) => Number(r.n) || 0);
    carolGoalCache = { at: Date.now(), key: `${season}|${a.date}`, p };
    p.catch(() => { carolGoalCache = { at: 0, key: '', p: null }; });
    return p;
  }
  const goalView = (count, s, night) => ({
    count,
    sang: s?.stats?.carol_sang === night,
    tiers: carols.GOAL_TIERS.map((t, i) => ({ at: t.at, min: t.min, reached: count >= t.at, got: s?.stats?.carol_goal?.night === night && i < s.stats.carol_goal.got })),
  });
  // Each tier of the tree lit tonight pays, once, everyone who sang tonight.
  function claimGoal(s, night, count) {
    if (s.stats.carol_sang !== night) return null;
    const got = s.stats.carol_goal?.night === night ? Number(s.stats.carol_goal.got) || 0 : 0;
    const reached = carols.GOAL_TIERS.filter((t) => count >= t.at).length;
    if (reached <= got) return null;
    const mins = carols.GOAL_TIERS.slice(got, reached).reduce((t, x) => t + x.min, 0);
    const amount = Math.max(100, Math.round(game.perSec(s) * mins * 60));
    s.balance += amount;
    s.total += amount;
    s.stats.carol_goal = { night, got: reached };
    s.log('carol_goal', String(reached), amount);
    return { tiers: reached, amount };
  }
  // The voice of each door: the best single song ever sung there this season (no practice).
  let carolVoiceCache = { at: 0, p: null };
  function carolVoices(season) {
    if (carolVoiceCache.p && Date.now() - carolVoiceCache.at < cacheMs(15000)) return carolVoiceCache.p;
    const p = pool.query(
      `SELECT r.host, r.character_id, c.name, MAX(r.score) AS best FROM snow_carol_runs r JOIN ${game.CHARS_SQL} c ON c.id = r.character_id
        WHERE r.season = ? AND r.practice = 0 AND r.grade IS NOT NULL AND r.score > 0 AND ${game.activeSql()}
        GROUP BY r.host, r.character_id, c.name`, [season]).then(([rows]) => {
      const m = new Map();
      for (const r of rows) {
        const cur = m.get(r.host);
        if (!cur || Number(r.best) > cur.score) m.set(r.host, { char_id: r.character_id, name: r.name, score: Number(r.best) });
      }
      return m;
    });
    carolVoiceCache = { at: Date.now(), p };
    p.catch(() => { carolVoiceCache = { at: 0, p: null }; });
    return p;
  }
  // The host's phone: only in production (local runs against a mirror of the real players), only
  // to players who switched the 'snow' push category on (services/push.js: off for everyone by default).
  function carolPush(push) {
    if (process.env.NODE_ENV !== 'production' || !push?.user_id) return;
    sendPushNotification(push.user_id, 'Κάλαντα στην πόρτα σου', push.body, { url: '/' }, 'snow').catch(() => {});
  }
  const pushFor = (host, names) => (host && !host.npc && host.user_id
    ? { user_id: host.user_id, body: `${names.join(', ') || 'Μια παρέα'}: κάλαντα στην πόρτα σου. Άκουσέ τα και απάντησε.` } : null);

  // The street for tonight: doors, songs, parts, open παρέες, your παρέες, your door's
  // inbox, the city's tree, tonight's best. 404 on any other day, so nobody finds it early.
  fastify.get('/api/snow/carols', pre, async (req, reply) => {
    const now = Date.now();
    const a = game.athens(now);
    if (!(await carolDays()).includes(a.date)) return reply.code(404).send({ error: 'Not found.' });
    const season = req.snow.season;
    const me = req.snow.charId;
    const myKey = `c:${me}`;
    const [hosts, [[row]], [board], voices, goalCount] = await Promise.all([
      carolHosts(),
      pool.query('SELECT stats, tool FROM snow_game WHERE season = ? AND character_id = ?', [season, me]),
      pool.query(
        `SELECT e.character_id, c.name, MAX(e.amount) AS best FROM snow_events e JOIN ${game.CHARS_SQL} c ON c.id = e.character_id
          WHERE e.season = ? AND e.kind = 'carol_score' AND e.at_utc >= ? AND ${game.activeSql()}
          GROUP BY e.character_id, c.name ORDER BY best DESC, e.character_id LIMIT 15`,
        [season, utc(a.dayStart)]
      ),
      carolVoices(season),
      carolGoalCount(season, a),
    ]);
    const groups = await loadGroups(pool, 'g.season = ? AND (g.night = ? OR g.created_at >= ?)', [season, a.date, utc(now - 30 * 3600e3)]);
    await settleGroups(pool, groups, hosts, now);
    const st = game.parseStats(row?.stats);
    const s = { stats: st };
    const tonight = st.carol_night === a.date;
    const paid = new Set(tonight ? st.carol_hosts || [] : []);
    const orn = new Set(Array.isArray(st.carol_orn) ? st.carol_orn : []);
    const stage = carols.stageFor(row?.tool);
    const views = groups.map((g) => groupView(g, hosts, me, now));
    const tonightViews = views.filter((v, i) => groups[i].night === a.date);
    const doors = hosts.filter((h) => h.char_id !== me);
    return {
      night: a.date,
      lanes: carols.LANES,
      stage,
      speeds: carols.SPEEDS.map((x) => ({ id: x.id, name: x.name, open: x.id <= stage })),
      parts: carols.PARTS,
      songs: carols.SONGS.map((x) => ({ id: x.id, title: x.title, greek: !!x.greek })),
      hosts: doors.map((h) => {
        const own = ownSong(h);
        const voice = voices.get(h.key);
        const here = tonightViews.filter((v) => v.host.key === h.key);
        return {
          ...doorOut(h), own, song: own ? own.id : carols.songFor(h.key, a.date), paid: paid.has(h.key), orn: orn.has(h.key),
          voice: voice ? { name: voice.name, score: voice.score, me: voice.char_id === me } : null,
          lit: here.filter((v) => v.status === 'sent' || v.status === 'answered').length,
          parea: here.find((v) => v.status === 'open' && !v.solo)?.id || null,
        };
      }),
      orn_count: doors.filter((h) => orn.has(h.key)).length,
      paid_s: tonight ? Number(st.carol_paid_s) || 0 : 0,
      cap_s: carols.NIGHT_CAP_SECS,
      best: tonight ? Number(st.carol_best) || 0 : 0,
      board: board.map((b, i) => ({ rank: i + 1, name: b.name, best: Number(b.best), me: b.character_id === me })),
      goal: goalView(goalCount, s, a.date),
      open: tonightViews.filter((v) => v.status === 'open' && !v.solo && !v.my_part && v.host.key !== myKey),
      mine: views.filter((v) => v.my_part && v.status !== 'gone'),
      inbox: views.filter((v) => v.host.key === myKey && (v.status === 'sent' || v.status === 'answered')),
      host_lines: carols.HOST_LINES,
      open_ms: carols.OPEN_MS,
      auto_ms: carols.AUTO_MS,
    };
  });

  // A performance to listen to: every part's hit notes on the song's beats. For the host of
  // the door, the carollers in it, and admins.
  fastify.get('/api/snow/carols/group/:id', pre, async (req, reply) => {
    const [hosts, [g]] = await Promise.all([carolHosts(), loadGroups(pool, 'g.id = ? AND g.season = ?', [Number(req.params.id) || 0, req.snow.season])]);
    const me = req.snow.charId;
    if (!g || !(g.host === `c:${me}` || g.parts.some((p) => p.character_id === me) || req.snow.admin)) return reply.code(404).send({ error: 'Not found.' });
    const host = hosts.find((h) => h.key === g.host);
    const song = songAt(host || { key: g.host, owner: true, clan: null }, g.song) || carols.SONG_BY_ID.get(g.song);
    if (!song) return reply.code(404).send({ error: 'Not found.' });
    return {
      group: groupView(g, hosts, me, Date.now()),
      bpm: song.bpm,
      beats: song.melody.reduce((t, [, d]) => t + d, 0),
      lyrics: carols.chart(song, 1, 1).lyrics,
      parts: g.parts.filter((p) => p.done_at).map((p) => ({
        part: p.part, name: p.name || (p.character_id < 0 ? 'ST' : '...'), grade: p.grade,
        notes: carols.heard(song, p.part, Number(p.speed), Number(p.seed), p.mask),
      })),
    };
  });

  // { action: 'start', host, song, speed, part, mode: 'solo'|'parea' } opens a performance at a door;
  // { action: 'start', group, part, speed } joins a παρέα; { action: 'start', practice: true, song, part, speed[, host] } practises.
  // -> the chart (and, joining, what the others already played). { action: 'finish', run, hit: [tile indices], encore }
  // -> the song judged and paid. { action: 'send', group } (the leader). { action: 'answer', group, answer, line } (the host).
  // { action: 'collect' } -> the treats of answered doors, the city tree. A run lives in stats.carol_run (inside withRow only).
  const CAROL_ACTIONS = ['start', 'finish', 'send', 'answer', 'collect'];
  fastify.post('/api/snow/carols', pre, async (req, reply) => {
    const b = req.body || {};
    if (!CAROL_ACTIONS.includes(b.action)) return reply.code(400).send({ error: 'Unknown action.' });
    const a0 = game.athens(Date.now());
    // every pool read before withRow: never await the pool while holding its connection
    const [days, hosts, voices, goalCount] = await Promise.all([carolDays(), carolHosts(), carolVoices(req.snow.season), carolGoalCount(req.snow.season, a0)]);
    const me = req.snow.charId;
    const myKey = `c:${me}`;
    let push = null;
    const res = await withRow(req.snow, async (s, now, conn) => {
      if (!s.unlocked) return LOCKED;
      const fail = (code, error) => ({ fail: { code, error } });
      const today = game.athens(now).date;
      const isDay = days.includes(today);
      const NO_GROUP = 'Αυτή η παρέα δεν υπάρχει.';

      if (b.action === 'start') {
        const practice = b.practice === true;
        if (!practice && !isDay) return fail(404, 'Not found.');
        const part = carols.PART_IDS.includes(b.part) ? b.part : null;
        if (!part) return fail(400, 'Pick a part.');
        const speed = Number(b.speed);
        if (!Number.isInteger(speed) || speed < 0 || speed >= carols.SPEEDS.length || (!practice && speed > carols.stageFor(s.tool))) return fail(400, 'Pick a speed you have unlocked.');
        let host = null;
        let song = null;
        let group = null;
        let accomp = [];
        const id = crypto.randomBytes(6).toString('hex');
        const seed = crypto.randomInt(2 ** 31);
        const takePart = async (gid) => {
          const [[slot]] = await conn.query(`SELECT id, character_id, done_at, ${isoOf('reserved_at')} AS reserved_at FROM snow_carol_parts WHERE group_id = ? AND part = ?`, [gid, part]);
          if (slot) {
            if (slot.done_at || (now - msOf(slot.reserved_at) < RESERVE_MS && slot.character_id !== me)) return false;
            const [u] = await conn.query(
              'UPDATE snow_carol_parts SET character_id = ?, run_id = ?, speed = ?, seed = ?, reserved_at = ? WHERE id = ? AND done_at IS NULL AND (reserved_at < ? OR character_id = ?)',
              [me, id, speed, seed, utc(now), slot.id, utc(now - RESERVE_MS), me]);
            return u.affectedRows > 0;
          }
          try {
            await conn.query('INSERT INTO snow_carol_parts (group_id, part, character_id, run_id, speed, seed, reserved_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
              [gid, part, me, id, speed, seed, utc(now)]);
            return true;
          } catch (e) {
            if (e.code === 'ER_DUP_ENTRY') return false;
            throw e;
          }
        };
        if (practice) {
          host = b.host ? hosts.find((h) => h.key === b.host) || null : null;
          song = songAt(host, b.song);
          if (!song) return fail(400, 'Unknown song.');
        } else if (b.group != null) {
          const [g] = await loadGroups(conn, 'g.id = ? AND g.season = ?', [Number(b.group) || 0, req.snow.season]);
          if (!g) return fail(404, NO_GROUP);
          const st = groupState(g, g.parts.filter((p) => p.done_at).length, now);
          if (g.solo || !st.open || g.night !== today) return fail(409, 'Αυτή η παρέα έχει ήδη τραγουδήσει.');
          host = hosts.find((h) => h.key === g.host);
          if (!host || host.char_id === me) return fail(404, 'Αυτή η πόρτα δεν υπάρχει πια.');
          const leftId = s.stats.carol_run?.id;
          if (g.parts.some((p) => p.character_id === me && p.part !== part && p.run_id !== leftId && (p.done_at || now - msOf(p.reserved_at) < RESERVE_MS))) return fail(409, 'Είσαι ήδη σε αυτή την παρέα.');
          song = songAt(host, g.song);
          if (!song) return fail(409, NO_GROUP);
          if (!(await takePart(g.id))) return fail(409, 'Αυτό το μέρος το πήρε κάποιος άλλος. Διάλεξε άλλο.');
          group = Number(g.id);
          accomp = g.parts.filter((p) => p.done_at && p.part !== part)
            .map((p) => ({ part: p.part, name: p.name || '...', notes: carols.heard(song, p.part, Number(p.speed), Number(p.seed), p.mask) }));
        } else {
          host = hosts.find((h) => h.key === b.host && h.char_id !== me);
          if (!host) return fail(404, 'Αυτή η πόρτα δεν υπάρχει πια.');
          song = songAt(host, b.song);
          if (!song) return fail(400, 'Unknown song.');
          const solo = b.mode !== 'parea';
          const [ins] = await conn.query(
            'INSERT INTO snow_carol_groups (season, night, host, host_name, song, speed, leader, solo, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [req.snow.season, today, host.key, String(host.name).slice(0, 191), song.id, speed, me, solo ? 1 : 0, utc(now)]);
          group = Number(ins.insertId);
          if (!(await takePart(group))) return fail(409, 'Αυτό το μέρος το πήρε κάποιος άλλος.');
        }
        // a song never finished (tab closed, another door): kept as started-only, its part freed for someone else
        const left = s.stats.carol_run;
        if (left?.id) {
          s.carols.push(carolRow(left, hosts.find((h) => h.key === left.host)?.name));
          if (left.group) await conn.query('DELETE FROM snow_carol_parts WHERE run_id = ? AND character_id = ? AND done_at IS NULL', [left.id, me]);
        }
        s.stats.carol_run = { id, group, part, host: host?.key || '', song: song.id, clan: host?.clan || null, speed, seed, at: now, practice };
        return { reply: { run: { id, group, practice, ...carols.chart(song, speed, seed, part), accomp } } };
      }

      if (b.action === 'finish') {
        const run = s.stats.carol_run;
        if (!run || run.id !== b.run) return fail(409, 'Αυτό το τραγούδι τελείωσε. Χτύπα ξανά την πόρτα.');
        delete s.stats.carol_run;
        const host = run.host ? hosts.find((h) => h.key === run.host) || null : null;
        const song = songAt(host, run.song) || carols.songById(run.song, run.clan);
        if (!song) return fail(409, 'Αυτό το τραγούδι τελείωσε. Χτύπα ξανά την πόρτα.');
        const elapsed = now - run.at;
        const expired = elapsed > carols.RUN_MAX_MS;
        const j = carols.judge(carols.chart(song, run.speed, run.seed, run.part || 'melody'), expired ? {} : b, elapsed);
        const graded = { grade: j.grade, hits: j.hits, tiles: j.tiles, encore: j.encore, score: j.score, perfect: j.perfect ? 1 : 0, expired: expired ? 1 : 0, ended_at: now };
        if (run.practice) { // tracked, never paid, never on a board
          s.carols.push(carolRow(run, host?.name, graded));
          return { reply: { result: { practice: true, grade: j.grade, hits: j.hits, tiles: j.tiles, encore: j.encore, score: j.score, perfect: j.perfect, part: run.part } } };
        }
        const night = game.athens(run.at).date; // a song that runs past midnight counts for the night it started
        const doorRes = host?.res ?? 0;
        carolNight(s, night);
        // every song pays for what was played; the first good song at a door tonight pays in full
        const repeat = s.stats.carol_hosts.includes(run.host);
        const first = !repeat && j.grade !== 'F';
        const rw = days.includes(night)
          ? carols.reward({ perSec: game.perSec(s), grade: j.grade, acc: j.acc, res: doorRes, speed: run.speed, stage: carols.stageFor(s.tool), paidSecs: s.stats.carol_paid_s, repeat, encore: j.encore })
          : { secs: 0, amount: 0 };
        if (rw.amount > 0) {
          s.balance += rw.amount;
          s.total += rw.amount;
          s.stats.carol_paid_s += rw.secs;
        }
        if (first) { s.stats.carol_hosts.push(run.host); game.bump(s, 'carol_visits'); }
        if (first || rw.amount > 0) s.log(first ? 'carol' : 'carol_more', run.host, rw.amount);
        // the keepsake: a light on your καραβάκι from every door you sang at well, kept all season
        if (!Array.isArray(s.stats.carol_orn)) s.stats.carol_orn = [];
        const ornNew = j.grade !== 'F' && !s.stats.carol_orn.includes(run.host);
        if (ornNew) s.stats.carol_orn.push(run.host);
        if (j.score > 0) s.log('carol_score', String(run.song).slice(0, 32), j.score); // tonight's board
        if (j.perfect) game.bump(s, 'carol_perfect');
        if (run.part && run.part !== 'melody' && j.grade !== 'F') {
          if (!Array.isArray(s.stats.carol_parts)) s.stats.carol_parts = [];
          if (!s.stats.carol_parts.includes(run.part)) s.stats.carol_parts.push(run.part);
        }
        s.stats.carol_best = Math.max(Number(s.stats.carol_best) || 0, j.score);
        if (carols.GOAL_GRADES.includes(j.grade)) s.stats.carol_sang = night;
        const voiceWas = voices.get(run.host);
        const voiceNew = j.score > 0 && (!voiceWas || j.score > voiceWas.score) && !req.snow.hidden;
        if (voiceNew) carolVoiceCache = { at: 0, p: null };
        // the part in its παρέα; sent when it's solo or the four parts are in
        let group = null;
        let lost = false;
        if (run.group) {
          const [u] = await conn.query(
            `UPDATE snow_carol_parts SET done_at = ?, grade = ?, hits = ?, tiles = ?, encore = ?, score = ?, mask = ?, reward = ?
              WHERE run_id = ? AND character_id = ? AND done_at IS NULL`,
            [utc(now), j.grade, j.hits, j.tiles, j.encore, j.score, j.mask, rw.amount, run.id, me]);
          lost = !u.affectedRows; // the part was taken over while away: the song still paid
          let [g] = await loadGroups(conn, 'g.id = ?', [run.group]);
          if (g) {
            const done = g.parts.filter((p) => p.done_at);
            if (!g.delivered_at && !g.answer && (g.solo || done.length >= carols.PART_IDS.length)) {
              const [d] = await conn.query('UPDATE snow_carol_groups SET delivered_at = ? WHERE id = ? AND delivered_at IS NULL AND answer IS NULL', [utc(now), g.id]);
              if (d.affectedRows) {
                g.delivered_at = new Date(now);
                if (host?.npc) await settleGroups(conn, [g], hosts, now);
                else push = pushFor(host, done.map((p) => p.name).filter(Boolean));
              }
            }
            [g] = await loadGroups(conn, 'g.id = ?', [run.group]);
            group = groupView(g, hosts, me, now);
          }
        }
        s.carols.push(carolRow(run, host?.name, {
          ...graded, reward: rw.amount, first_treat: first && rw.amount > 0 ? 1 : 0, again: repeat ? 1 : 0, orn_new: ornNew ? 1 : 0,
        }));
        const treats = await collectTreats(s, conn, req.snow, hosts);
        const goal = claimGoal(s, night, goalCount + (carols.GOAL_GRADES.includes(j.grade) ? 1 : 0));
        return {
          reply: {
            result: {
              grade: j.grade, hits: j.hits, tiles: j.tiles, encore: j.encore, score: j.score, perfect: j.perfect, part: run.part,
              reward: rw.amount, repeat, capped: rw.amount === 0 && s.stats.carol_paid_s >= carols.NIGHT_CAP_SECS - 1,
              orn_new: ornNew, orn_count: s.stats.carol_orn.length, voice_new: voiceNew, lost,
              best: s.stats.carol_best, paid_s: s.stats.carol_paid_s,
            },
            group, treats, goal,
          },
        };
      }

      if (b.action === 'send') {
        const [g] = await loadGroups(conn, 'g.id = ? AND g.season = ?', [Number(b.group) || 0, req.snow.season]);
        if (!g || g.leader !== me) return fail(404, NO_GROUP);
        const done = g.parts.filter((p) => p.done_at);
        if (g.delivered_at || g.answer || groupState(g, done.length, now).sentAt != null) return fail(409, 'Η παρέα έχει ήδη σταλεί.');
        if (!done.length) return fail(409, 'Πρώτα πρέπει να τραγουδήσει κάποιος.');
        await conn.query('UPDATE snow_carol_groups SET delivered_at = ? WHERE id = ? AND delivered_at IS NULL', [utc(now), g.id]);
        g.delivered_at = new Date(now);
        const host = hosts.find((h) => h.key === g.host);
        if (!host || host.npc) await settleGroups(conn, [g], hosts, now);
        else push = pushFor(host, done.map((p) => p.name).filter(Boolean));
        const treats = await collectTreats(s, conn, req.snow, hosts);
        return { reply: { group: groupView(g, hosts, me, now), treats } };
      }

      if (b.action === 'answer') {
        const [g] = await loadGroups(conn, 'g.id = ? AND g.season = ?', [Number(b.group) || 0, req.snow.season]);
        if (!g || g.host !== myKey) return fail(404, NO_GROUP);
        const line = Number(b.line);
        if (!carols.ANSWERS.includes(b.answer) || !Number.isInteger(line) || line < 0 || line >= carols.HOST_LINES[b.answer].length) return fail(400, 'Pick an answer.');
        const done = g.parts.filter((p) => p.done_at);
        const st = groupState(g, done.length, now);
        if (st.sentAt == null) return fail(409, 'Η παρέα δεν έχει τελειώσει ακόμα.');
        const host = hosts.find((h) => h.key === g.host);
        const acc = accOf(done);
        const [u] = await conn.query(
          `UPDATE snow_carol_groups SET delivered_at = COALESCE(delivered_at, ?), answer = ?, line = ?, answered_by = 'host', answered_at = ?, acc = ?, members = ?
            WHERE id = ? AND answer IS NULL`, [utc(st.sentAt), b.answer, line, utc(now), acc, done.length, g.id]);
        if (!u.affectedRows) return fail(409, 'Η πόρτα έχει ήδη απαντήσει.');
        await conn.query('UPDATE snow_carol_parts SET treat_s = ? WHERE group_id = ? AND done_at IS NOT NULL',
          [carols.treatSecs(b.answer, host?.res ?? 0, done.length), g.id]);
        Object.assign(g, { answer: b.answer, line, answered_by: 'host', answered_at: new Date(now), acc, members: done.length });
        // the host is thanked for answering (a few production-minutes, up to HOST_MAX a night)
        carolNight(s, today);
        let paidHost = 0;
        if ((Number(s.stats.carol_host_n) || 0) < carols.HOST_MAX) {
          paidHost = Math.max(100, Math.round(game.perSec(s) * carols.HOST_SECS));
          s.stats.carol_host_n = (Number(s.stats.carol_host_n) || 0) + 1;
          s.balance += paidHost;
          s.total += paidHost;
        }
        s.log('carol_answer', b.answer, paidHost);
        game.bump(s, 'carol_answers');
        return { reply: { answered: groupView(g, hosts, me, now), host_paid: paidHost } };
      }

      // collect: the treats of doors that answered, and the city's tree
      const treats = await collectTreats(s, conn, req.snow, hosts);
      const goal = claimGoal(s, today, goalCount);
      return { reply: { treats, goal, goal_view: goalView(goalCount, s, today) } };
    });
    if (!res.fail) carolPush(push);
    return send(reply, req.snow, res, res.out?.reply || {});
  });

  // ── Το Χρηματιστήριο του Αγίου Κάιν (services/snowMarket.js) ──
  // Open from snow_market.open_ms (Admin > Snow); trading stops at close_ms (Christmas): Santa Caine
  // delivers the Touchstone gifts and every position is cashed out (marketSweep), then the tab shows
  // the results until the season ends. Nothing at all before it opens (404, no key in /me), like the casino.
  // Lock order: the market row, then the player's (withRow opts.before), like the roulette.
  let mktCfgCache = { at: 0, v: null };
  async function marketCfg() {
    if (Date.now() - mktCfgCache.at < cacheMs(5000)) return mktCfgCache.v;
    let v = null;
    try {
      const x = JSON.parse((await getSetting('snow_market', '')) || 'null');
      if (x && Number.isInteger(x.open_ms) && Number.isInteger(x.close_ms) && x.open_ms < x.close_ms) v = { open_ms: x.open_ms, close_ms: x.close_ms };
    } catch { v = null; }
    mktCfgCache = { at: Date.now(), v };
    return v;
  }
  const mktVisible = (cfg, now) => !!cfg && now >= cfg.open_ms && game.seasonOpen(now);
  const mktTrading = (cfg, now) => mktVisible(cfg, now) && now < cfg.close_ms;

  // What moves the clan stocks: the game and the chronicle, by clan, active characters only.
  // Read outside any transaction and shared for a minute (one set of queries per process per minute).
  const CLAN_RX = {
    Ventrue: /ventrue|βεντρού/i, Toreador: /toreador|τορεαντόρ/i, Tremere: /tremere|τρεμέρ/i, Nosferatu: /nosferatu|νοσφεράτου/i,
    Gangrel: /gangrel|γκάνγκρελ/i, Brujah: /brujah|μπρούχα/i, Malkavian: /malkavian|μαλκάβιαν/i, Lasombra: /lasombra|λασόμπρα/i,
    Hecata: /hecata/i, 'The Ministry': /ministry/i, 'Banu Haqim': /banu haqim/i, Ravnos: /ravnos/i, Salubri: /salubri/i,
    Tzimisce: /tzimisce/i, Caitiff: /caitiff/i, 'Thin-blood': /thin-?blood/i,
  };
  let sigCache = { at: 0, p: null };
  function marketSignals(season) {
    if (sigCache.p && Date.now() - sigCache.at < cacheMs(60000)) return sigCache.p;
    const p = computeSignals(season);
    sigCache = { at: Date.now(), p };
    p.catch(() => { sigCache = { at: 0, p: null }; });
    return p;
  }
  async function computeSignals(season) {
    const now = Date.now();
    const ago = (h) => utc(now - h * 3600e3);
    const hourFrom = (h) => utc(Math.floor((now - h * 3600e3) / 3600e3) * 3600e3);
    const A = game.activeSql();
    const C = game.CHARS_SQL;
    const q = async (sql, args) => (await pool.query(sql, args))[0];
    const [members, snow, xp, hunts, messy, casinoRows, carolRows, bal] = await Promise.all([
      q(`SELECT c.clan, COUNT(*) AS n FROM ${C} c WHERE ${A} GROUP BY c.clan`),
      q(`SELECT c.clan, SUM(a.snow) AS v FROM snow_activity a JOIN ${C} c ON c.id = a.character_id
          WHERE a.season = ? AND a.hour_utc >= ? AND ${A} GROUP BY c.clan`, [season, hourFrom(2)]),
      q(`SELECT c.clan, SUM(GREATEST(x.cost, 0)) AS v FROM xp_log x JOIN ${C} c ON c.id = x.character_id
          WHERE x.created_at >= ? AND ${A} GROUP BY c.clan`, [ago(24)]),
      q(`SELECT c.clan, SUM(f.outcome IN ('success', 'critical')) AS good, SUM(f.outcome = 'failure') AS bad,
                SUM(f.outcome IN ('messy_critical', 'bestial_failure')) AS messy
           FROM feedings f JOIN ${C} c ON c.id = f.character_id
          WHERE f.status = 'resolved' AND COALESCE(f.resolved_at, f.created_at) >= ? AND ${A} GROUP BY c.clan`, [ago(24)]),
      q(`SELECT c.clan, SUM(d.messy_crit = 1) + SUM(d.bestial_failure = 1) AS v FROM dice_rolls d JOIN ${C} c ON c.id = d.character_id
          WHERE d.created_at >= ? AND COALESCE(d.is_hidden, 0) = 0 AND ${A} GROUP BY c.clan`, [ago(24)]),
      q(`SELECT c.clan, SUM(b.net > 0) AS won, SUM(b.net < 0) AS lost FROM snow_casino_bets b JOIN ${C} c ON c.id = b.character_id
          WHERE b.season = ? AND b.at_utc >= ? AND ${A} GROUP BY c.clan`, [season, ago(2)]),
      q(`SELECT c.clan, COUNT(*) AS v FROM snow_carol_runs r JOIN ${C} c ON c.id = r.character_id
          WHERE r.season = ? AND r.started_at >= ? AND ${A} GROUP BY c.clan`, [season, ago(2)]),
      q(`SELECT g.character_id, g.balance,
                COALESCE(SUM(IF(a.hour_utc >= ?, a.snow, 0)), 0) AS r1, COALESCE(SUM(IF(a.hour_utc < ?, a.snow, 0)), 0) AS r0
           FROM snow_game g JOIN ${C} c ON c.id = g.character_id
           LEFT JOIN snow_activity a ON a.season = g.season AND a.character_id = g.character_id AND a.hour_utc >= ? AND a.hour_utc < ?
          WHERE g.season = ? AND ${A} GROUP BY g.character_id, g.balance`, [hourFrom(2), hourFrom(2), hourFrom(4), hourFrom(0), season]),
    ]);
    // public news, announcements and rumours of the last two days, mentions per clan
    const [news, rumors] = await Promise.all([
      q('SELECT title, subtitle, body FROM news_entries WHERE COALESCE(is_private, 0) = 0 AND COALESCE(published_at, created_at) >= ?', [ago(48)]),
      q('SELECT title, body FROM rumors WHERE created_at >= ?', [ago(48)]),
    ]);
    const by = (rows, k = 'v') => Object.fromEntries(rows.map((r) => [r.clan, Number(r[k]) || 0]));
    const mem = by(members, 'n');
    const clans = Object.keys(mem);
    const memAll = clans.reduce((a, c) => a + mem[c], 0) || 1;
    const share = (vals) => {
      const all = Object.values(vals).reduce((a, v) => a + v, 0);
      return (clan) => (all > 0 ? Math.log(((vals[clan] || 0) / all + 0.02) / (mem[clan] / memAll + 0.02)) : 0);
    };
    const snowZ = share(by(snow));
    const carolZ = share(by(carolRows));
    const xpBy = by(xp);
    const xpMean = clans.reduce((a, c) => a + (xpBy[c] || 0), 0) / memAll;
    const huntBy = Object.fromEntries(hunts.map((r) => [r.clan, r]));
    const messyBy = by(messy);
    const casBy = Object.fromEntries(casinoRows.map((r) => [r.clan, r]));
    const texts = [...news.map((n) => `${n.title} ${n.subtitle || ''} ${n.body || ''}`), ...rumors.map((r) => `${r.title} ${r.body || ''}`)];
    const sig = {};
    for (const clan of clans) {
      const co = mkt.CLAN_CO[clan];
      if (!co) continue;
      const h = huntBy[clan] || {};
      const cs = casBy[clan] || {};
      const rx = CLAN_RX[clan];
      // XP, hunts and messy criticals are private: in a clan of 1-2 active players they would show one
      // player's play on the board, so they only move clans of 3 or more
      const priv = mem[clan] >= 3;
      sig[co.t] = {
        snow: snowZ(clan),
        carols: carolZ(clan),
        xp: priv ? Math.log(((xpBy[clan] || 0) / mem[clan] + 1) / (xpMean + 1)) : 0,
        hunt: priv ? ((Number(h.good) || 0) - 0.5 * (Number(h.bad) || 0)) / 2 : 0,
        messy: priv ? -((Number(h.messy) || 0) + (messyBy[clan] || 0)) : 0,
        casino: ((Number(cs.won) || 0) - (Number(cs.lost) || 0)) / 5,
        news: rx ? Math.min(4, texts.filter((t) => rx.test(t)).length) / 2 : 0,
      };
    }
    // the players' companies: their founder's snow of the last two hours against the two before. Against
    // their own pace, not other players': against the median it measured rank, and a rich founder's
    // company sat at the top of its range from the first minute (founding was a free +20%, review 12-21).
    const pace = Object.fromEntries(bal.map((r) => [r.character_id, Math.log(((Number(r.r1) || 0) + 1) / ((Number(r.r0) || 0) + 1)) / 2]));
    const founderZ = (c) => pace[c] || 0;
    // the city's companies: this window against the one before (whole hours, so a pulse holds for the hour)
    const [[city], [house], [kal], [blood], [press]] = await Promise.all([
      q(`SELECT SUM(IF(hour_utc >= ?, snow, 0)) AS s1, SUM(IF(hour_utc < ?, snow, 0)) AS s0,
                SUM(IF(hour_utc >= ?, play_s, 0)) AS p1, SUM(IF(hour_utc < ?, play_s, 0)) AS p0
           FROM snow_activity WHERE season = ? AND hour_utc >= ? AND hour_utc < ?`,
        [hourFrom(2), hourFrom(2), hourFrom(2), hourFrom(2), season, hourFrom(4), hourFrom(0)]),
      q('SELECT -SUM(net) AS won, SUM(stake) AS staked FROM snow_casino_bets WHERE season = ? AND at_utc >= ?', [season, ago(2)]),
      q('SELECT SUM(started_at >= ?) AS n1, SUM(started_at < ?) AS n0 FROM snow_carol_runs WHERE season = ? AND started_at >= ?', [ago(2), ago(2), season, ago(4)]),
      q(`SELECT SUM(COALESCE(resolved_at, created_at) >= ?) AS n1, SUM(COALESCE(resolved_at, created_at) < ?) AS n0
           FROM feedings WHERE status = 'resolved' AND COALESCE(resolved_at, created_at) >= ?`, [ago(24), ago(24), ago(48)]),
      q(`SELECT (SELECT COUNT(*) FROM news_entries WHERE COALESCE(is_private, 0) = 0 AND COALESCE(published_at, created_at) >= ?)
              + (SELECT COUNT(*) FROM rumors WHERE created_at >= ?) AS n1,
                (SELECT COUNT(*) FROM news_entries WHERE COALESCE(is_private, 0) = 0 AND COALESCE(published_at, created_at) >= ? AND COALESCE(published_at, created_at) < ?)
              + (SELECT COUNT(*) FROM rumors WHERE created_at >= ? AND created_at < ?) AS n0`, [ago(24), ago(24), ago(48), ago(24), ago(48), ago(24)]),
    ]);
    // today against yesterday, city-wide (never per player or clan): XP spent, messages, downtimes, boons, messy dice
    const day = (sql, extra = []) => q(sql, [ago(24), ago(24), ago(48), ...extra]).then(([r]) => r || {});
    const [xpDay, chatDay, mailDay, groupDay, dtDay, boonDay, messyDay] = await Promise.all([
      day('SELECT SUM(IF(created_at >= ?, GREATEST(cost, 0), 0)) AS n1, SUM(IF(created_at < ?, GREATEST(cost, 0), 0)) AS n0 FROM xp_log WHERE created_at >= ?'),
      day('SELECT SUM(created_at >= ?) AS n1, SUM(created_at < ?) AS n0 FROM chat_messages WHERE created_at >= ?'),
      day('SELECT SUM(created_at >= ?) AS n1, SUM(created_at < ?) AS n0 FROM email_messages WHERE created_at >= ?'),
      day('SELECT SUM(created_at >= ?) AS n1, SUM(created_at < ?) AS n0 FROM chat_group_messages WHERE created_at >= ?'),
      day('SELECT SUM(created_at >= ?) AS n1, SUM(created_at < ?) AS n0 FROM downtimes WHERE created_at >= ?'),
      day('SELECT SUM(created_at >= ?) AS n1, SUM(created_at < ?) AS n0 FROM boons WHERE created_at >= ?'),
      day('SELECT SUM(created_at >= ?) AS n1, SUM(created_at < ?) AS n0 FROM dice_rolls WHERE created_at >= ? AND COALESCE(is_hidden, 0) = 0 AND (messy_crit = 1 OR bestial_failure = 1)'),
    ]);
    // golden snowflakes caught city-wide, the last two hours against the two before: shooting stars for the planetarium
    const [[stars]] = await pool.query("SELECT SUM(at_utc >= ?) AS n1, SUM(at_utc < ?) AS n0 FROM snow_events WHERE season = ? AND kind = 'golden' AND at_utc >= ?", [ago(2), ago(2), season, ago(4)]);
    const msgs = (k) => (Number(chatDay[k]) || 0) + (Number(mailDay[k]) || 0) + (Number(groupDay[k]) || 0);
    const vs = (a, b) => Math.log(((Number(a) || 0) + 1) / ((Number(b) || 0) + 1));
    const staked = Number(house?.staked) || 0;
    const pulse = {
      SNOW: vs(city?.s1, city?.s0),
      KUMU: vs(city?.p1, city?.p0),
      C777: staked > 0 ? 10 * (Number(house.won) || 0) / staked : 0, // the house's take, as a share of what was staked
      ALTR: vs(kal?.n1, kal?.n0),
      BLOD: vs(blood?.n1, blood?.n0),
      EPKA: vs(press?.n1, press?.n0),
      PYTH: vs(xpDay.n1, xpDay.n0),
      SKNT: vs(msgs('n1'), msgs('n0')),
      POST: vs(dtDay.n1, dtDay.n0),
      BOON: vs(boonDay.n1, boonDay.n0),
      KRNS: vs(stars?.n1, stars?.n0),
      MASQ: -vs(messyDay.n1, messyDay.n0), // breaches of the Masquerade sink the insurer
    };
    for (const [t, z] of Object.entries(pulse)) sig[t] = { pulse: z };
    return { sig, founderZ, clans };
  }
  // The live signals for every stock now on the board (the players' companies added).
  const sigFor = (m, S) => {
    const out = { ...S.sig };
    for (const st of Object.values(m.stocks)) if (st.kind === 'co') out[st.t] = { founder: S.founderZ(st.founder) };
    return out;
  };

  const loadMarket = (raw) => JSON.parse(raw);
  async function lockMarket(conn, season, S) {
    const read = async () => (await conn.query('SELECT state FROM snow_market WHERE season = ? FOR UPDATE', [season]))[0][0];
    let row = await read();
    if (!row) {
      await conn.query('INSERT IGNORE INTO snow_market (season, state, updated_at) VALUES (?, ?, UTC_TIMESTAMP(3))',
        [season, JSON.stringify(mkt.newMarket(S.clans, Date.now(), season))]);
      row = await read();
    }
    const m = loadMarket(row.state);
    return { m, seq0: m.seq, aade0: m.aade || 0 };
  }
  // Saves the market, and pays the ΑΑΔΕ's new cuts (5% of every transaction, counted in m.aade) into its account.
  async function saveMarket(conn, season, lk) {
    if (lk.m.seq === lk.seq0) return;
    await conn.query('UPDATE snow_market SET state = ?, updated_at = UTC_TIMESTAMP(3) WHERE season = ?', [JSON.stringify(lk.m), season]);
    const cut = (lk.m.aade || 0) - lk.aade0;
    if (cut >= 1) await payAade(conn, season, cut);
  }
  const readMarket = async (season) => {
    const [[row]] = await pool.query('SELECT state FROM snow_market WHERE season = ?', [season]);
    return row ? loadMarket(row.state) : null;
  };
  // Time moves the market on (adds the clans that turned up since).
  const marketTick = (m, S, now) => { mkt.addClans(m, S.clans, now); return mkt.tick(m, now, sigFor(m, S)); };
  const mktRow = (season, c, kind, x, now) => [season, c, kind, x.t ?? null, x.qty ?? null, x.price ?? null, x.snow ?? 0, x.net ?? 0, x.detail == null ? null : JSON.stringify(x.detail), utc(now)];
  const mktLog = (conn, rows) => (rows.length
    ? conn.query('INSERT INTO snow_market_trades (season, character_id, kind, ticker, qty, price, snow, net, detail, at_utc) VALUES ?', [rows])
    : null);
  // Pays a player who is not the one asking (the Christmas cash-out, a delisting): straight SQL on their row.
  async function marketPay(conn, season, r, kind, now) {
    await conn.query(
      `UPDATE snow_game SET balance = balance + ?, total = GREATEST(0, total + ?),
              stats = JSON_SET(COALESCE(stats, '{}'), '$.mkt_net', COALESCE(JSON_VALUE(stats, '$.mkt_net'), 0) + ?)
        WHERE season = ? AND character_id = ?`, [r.balance, r.net, r.net, season, r.c]);
    await mktLog(conn, [mktRow(season, r.c, kind, { snow: r.balance, net: r.net, detail: r.sold ? { sold: r.sold } : null }, now)]);
    await conn.query('INSERT INTO snow_events (season, character_id, kind, ref, amount, at_utc) VALUES (?, ?, ?, ?, ?, ?)', [season, r.c, `mkt_${kind}`, null, r.net, utc(now)]);
  }
  // The market moves the player's board total by `net` (profits and losses count, like the casino),
  // never below 0, and kept out of snow_activity (city goal, cleared-snow stats).
  function marketNet(s, net) {
    const t0 = s.total;
    s.total = Math.max(0, s.total + net);
    s.casino_net += s.total - t0;
    s.stats.mkt_net = (Number(s.stats.mkt_net) || 0) + net;
  }

  // Christmas: the first request after close_ms closes the market for good and pays everyone;
  // the Touchstone gifts start working (stats.tgift_on: services/snowGame.js mult).
  let mktSweptAt = 0;
  async function marketSweep(season, force = false) {
    if (!force && Date.now() - mktSweptAt < cacheMs(30_000)) return;
    mktSweptAt = Date.now();
    const cfg = await marketCfg();
    if (!cfg || Date.now() < cfg.close_ms) return;
    const m0 = await readMarket(season);
    if (!m0 || m0.closed) return;
    const S = await marketSignals(season);
    await pokerTx(async (conn) => {
      const lk = await lockMarket(conn, season, S);
      if (lk.m.closed) return;
      const now = Date.now();
      marketTick(lk.m, S, Math.min(now, cfg.close_ms)); // the last minutes before the bell
      for (const r of mkt.close(lk.m, now)) await marketPay(conn, season, r, 'close', now);
      await conn.query(`UPDATE snow_game SET stats = JSON_SET(stats, '$.tgift_on', 1)
                         WHERE season = ? AND JSON_VALUE(stats, '$.tgift') > 0`, [season]);
      await saveMarket(conn, season, lk);
    });
  }

  // The player's Touchstones, from their CURRENT character's sheet (a player on an old character's
  // save still has their own sheet). Names only, and only ever sent to their owner.
  async function touchstonesOf(ids, userId) {
    if (ids.practice || ids.charId === game.THYMIOS.id) return [];
    const [[ch]] = await pool.query('SELECT sheet FROM characters WHERE user_id = ? ORDER BY id LIMIT 1', [userId]);
    const list = parseSheet(ch?.sheet).touchstones;
    if (!Array.isArray(list)) return [];
    return list.slice(0, mkt.MAX_TOUCH).map((x) => {
      const raw = x && typeof x === 'object' ? x.name || x.title || '' : String(x ?? '');
      const name = (typeof x === 'object' ? raw : raw.split(/[:-]/)[0]).trim().slice(0, 60);
      return name;
    }).filter(Boolean);
  }
  const NO_TOUCH = ['Ένας θνητός που ακόμα σε θυμάται'];
  async function marketOut(req, m, s, now, cfg) {
    const names = await touchstonesOf(req.snow, req.user.id);
    const list = names.length ? names : NO_TOUCH;
    const gifts = s.stats.mkt_gifts || {};
    const v = mkt.view(m, req.snow.charId, now, { balance: s.balance, open: mktTrading(cfg, now), close_ms: cfg.close_ms });
    v.touchstones = list.map((name, i) => ({ i, name, wish: mkt.wishOf(req.snow.charId, i, name, m), gift: gifts[i] || null }));
    v.gift_cost = mkt.giftCost(game.perSec(s)) * (1 + mkt.SPREAD); // the price and the ΑΑΔΕ's 5%
    v.gift_pct = mkt.GIFT_PCT;
    v.wish_pct = mkt.WISH_PCT;
    v.gift_bonus = Number(s.stats.tgift) || 0;
    v.delivered = !!s.stats.tgift_on;
    return v;
  }

  fastify.get('/api/snow/market', pre, async (req, reply) => {
    const cfg = await marketCfg();
    const now0 = Date.now();
    if (!mktVisible(cfg, now0)) return reply.code(404).send({ error: 'Not found.' });
    const season = req.snow.season;
    if (now0 >= cfg.close_ms) await marketSweep(season, true);
    let m = await readMarket(season);
    if (!m || (!m.closed && now0 - m.tick_ms >= mkt.TICK_MS)) {
      const S = await marketSignals(season);
      m = await pokerTx(async (conn) => {
        const lk = await lockMarket(conn, season, S);
        if (!lk.m.closed) marketTick(lk.m, S, Math.min(Date.now(), cfg.close_ms));
        await saveMarket(conn, season, lk);
        return lk.m;
      });
    }
    const r = await withRow(req.snow, () => {});
    return { ...(req.query?.gs ? await view(req.snow, r.s, r.now) : {}), market: await marketOut(req, m, r.s, r.now, cfg) };
  });

  // { action: 'buy', t, snow } | { action: 'sell', t, qty | 'all' } | { action: 'found', name, ticker, product, stake }
  // | { action: 'gift', i, t, product } | { action: 'follow', lead, snow } | { action: 'unfollow' } | { action: 'claim' }
  // | { action: 'bond', t, snow } | { action: 'redeem', id } | { action: 'insure', t }
  fastify.post('/api/snow/market', pre, async (req, reply) => {
    const cfg = await marketCfg();
    const b = req.body || {};
    const season = req.snow.season;
    if (!mktVisible(cfg, Date.now())) return reply.code(404).send({ error: 'Not found.' });
    if (Date.now() >= cfg.close_ms) {
      await marketSweep(season, true);
      return reply.code(409).send({ error: 'Η αγορά έκλεισε: ο Άγιος Κάιν μοίρασε τα δώρα.' });
    }
    const unnamed = req.snow.hidden && !req.snow.aade; // ΕΣΠΑ (the admin) trades in the open
    if (unnamed && ['found', 'follow'].includes(b.action)) return reply.code(403).send({ error: 'Ένας κρυφός χαρακτήρας δεν εμφανίζεται στο ταμπλό.' });
    const S = await marketSignals(season); // before withRow: never await the pool while holding its connection
    const name = unnamed ? '' : req.snow.aade ? 'ΕΣΠΑ' : await seatName(req.snow); // a hidden character trades unnamed: off the public board and feed
    const touch = b.action === 'gift' ? await touchstonesOf(req.snow, req.user.id) : null;
    let lk = null;
    const res = await withRow(req.snow, async (s, now, conn) => {
      if (!s.unlocked) return LOCKED;
      // ΕΣΠΑ has unlimited snow (user 12-21, for chaos): trades run on a bottomless purse and its real
      // balance (the ΑΑΔΕ's takings) is put back after, so nothing it does ever draws it down.
      const kept = req.snow.aade ? s.balance : null;
      if (kept !== null) s.balance = 1e15;
      marketTick(lk.m, S, now);
      const c = req.snow.charId;
      const fail = (error) => ({ fail: { code: 409, error } });
      const rows = [];
      let out = {};
      // dividends are taken with any action
      const owed = mkt.claim(lk.m, c);
      if (owed) { s.balance += owed; rows.push(mktRow(season, c, 'div', { snow: owed }, now)); s.log('mkt_div', null, owed); }
      // and what bankruptcies left in the pending account: lost shares, bond recoveries, insurance payouts
      const pend = mkt.settle(lk.m, c);
      if (pend.items.length) {
        s.balance += pend.snow;
        marketNet(s, pend.net);
        for (const x of pend.items) rows.push(mktRow(season, c, x.kind, { t: x.t, qty: x.qty ?? null, snow: x.snow, net: x.net }, now));
        s.log('mkt_pend', null, pend.net);
      }
      if (b.action === 'buy') {
        const r = mkt.buy(lk.m, c, name, String(b.t || ''), Math.floor(Number(b.snow)), s.balance, now);
        if (r.error) return fail(r.error);
        s.balance -= r.fill.snow;
        mkt.mirror(lk.m, c);
        rows.push(mktRow(season, c, 'buy', { t: r.fill.t, qty: r.fill.qty, price: r.fill.avg, snow: r.fill.snow }, now));
        s.log('mkt_buy', r.fill.t, r.fill.snow);
        out = { fill: r.fill };
      } else if (b.action === 'sell') {
        const r = mkt.sell(lk.m, c, name, String(b.t || ''), b.qty === 'all' ? 'all' : Number(b.qty), now);
        if (r.error) return fail(r.error);
        s.balance += r.fill.snow;
        marketNet(s, r.fill.net);
        mkt.mirror(lk.m, c);
        rows.push(mktRow(season, c, 'sell', { t: r.fill.t, qty: r.fill.qty, price: r.fill.avg, snow: r.fill.snow, net: r.fill.net }, now));
        s.log('mkt_sell', r.fill.t, r.fill.net);
        out = { fill: r.fill };
      } else if (b.action === 'found') {
        const stake = Math.floor(Number(b.stake));
        const r = mkt.found(lk.m, c, name, b, stake, s.balance, now);
        if (r.error) return fail(r.error);
        s.balance -= stake; // the ΑΑΔΕ's 5% comes out of the stake, like any buy
        rows.push(mktRow(season, c, 'found', { t: r.t, snow: stake, detail: { fee: r.fee, name: lk.m.stocks[r.t].name, product: lk.m.stocks[r.t].products[0] } }, now));
        s.log('mkt_found', r.t, stake);
        out = { founded: r.t };
      } else if (b.action === 'gift') {
        const list = touch.length ? touch : NO_TOUCH;
        const i = Number(b.i);
        if (!Number.isInteger(i) || i < 0 || i >= list.length) return fail('Σε ποιον είναι το δώρο;');
        const gifts = s.stats.mkt_gifts || {};
        const cost = mkt.giftCost(game.perSec(s));
        const wish = mkt.wishOf(c, i, list[i], lk.m);
        const r = mkt.gift(lk.m, c, name, i, String(b.t || ''), String(b.product || ''), wish, cost, s.balance, gifts, now);
        if (r.error) return fail(r.error);
        s.balance -= r.cost;
        gifts[i] = { t: b.t, product: b.product, wished: r.wished, pct: r.pct, ms: now };
        s.stats.mkt_gifts = gifts;
        s.stats.tgift = Object.values(gifts).reduce((a, g) => a + (Number(g.pct) || 0), 0);
        rows.push(mktRow(season, c, 'gift', { t: b.t, snow: r.cost, detail: { product: b.product, wished: r.wished, pct: r.pct } }, now)); // never the Touchstone's name
        s.log('mkt_gift', b.t, r.cost);
        out = { gift: { wished: r.wished, pct: r.pct } };
      } else if (b.action === 'follow') {
        const lead = Number(b.lead);
        const L = lk.m.pos[lead];
        const r = mkt.follow(lk.m, c, name, lead, L?.name || '', Math.floor(Number(b.snow)), s.balance, now);
        if (r.error) return fail(r.error);
        s.balance -= Math.floor(Number(b.snow));
        rows.push(mktRow(season, c, 'follow', { snow: Math.floor(Number(b.snow)), detail: { lead } }, now));
        s.log('mkt_follow', lead, Math.floor(Number(b.snow)));
      } else if (b.action === 'unfollow') {
        const r = mkt.unfollow(lk.m, c, now);
        if (r.error) return fail(r.error);
        s.balance += r.snow;
        marketNet(s, r.net);
        rows.push(mktRow(season, c, 'unfollow', { snow: r.snow, net: r.net, detail: { lead: r.lead, in: r.in } }, now));
        s.log('mkt_unfollow', r.lead, r.net);
        out = { unfollow: { snow: r.snow, net: r.net } };
      } else if (b.action === 'bond') {
        const r = mkt.bond(lk.m, c, name, String(b.t || ''), Math.floor(Number(b.snow)), s.balance, now);
        if (r.error) return fail(r.error);
        s.balance -= r.bond.amt;
        rows.push(mktRow(season, c, 'bond', { t: r.bond.t, snow: r.bond.amt, detail: { id: r.bond.id, rate: r.bond.rate } }, now));
        s.log('mkt_bond', r.bond.t, r.bond.amt);
        out = { bond: r.bond };
      } else if (b.action === 'redeem') {
        const r = mkt.redeem(lk.m, c, b.id, now);
        if (r.error) return fail(r.error);
        s.balance += r.snow;
        marketNet(s, r.net);
        rows.push(mktRow(season, c, 'redeem', { t: r.t, snow: r.snow, net: r.net, detail: { amt: r.amt, interest: r.interest } }, now));
        s.log('mkt_redeem', r.t, r.net);
        out = { redeem: r };
      } else if (b.action === 'insure') {
        const r = mkt.insure(lk.m, c, String(b.t || ''), s.balance, now, cfg.close_ms);
        if (r.error) return fail(r.error);
        s.balance -= r.premium;
        rows.push(mktRow(season, c, 'insure', { t: String(b.t), snow: r.premium, detail: { cover: r.cover } }, now));
        s.log('mkt_insure', b.t, r.premium);
        out = { insure: r };
      } else if (b.action !== 'claim') {
        return { fail: { code: 400, error: 'Unknown action.' } };
      }
      await mktLog(conn, rows);
      await saveMarket(conn, season, lk);
      if (kept !== null) s.balance = kept;
      return { ...out, owed, pend: pend.items.length ? { snow: pend.snow, net: pend.net } : null };
    }, { before: async (conn) => { lk = await lockMarket(conn, season, S); return lk; } });
    if (res.fail) return send(reply, req.snow, res);
    return { ...(await view(req.snow, res.s, res.now)), ...res.out, market: await marketOut(req, lk.m, res.s, res.now, cfg) };
  });

  // Admin > Snow: the market's times, the storytellers' headlines (a shock to one stock or all),
  // and taking a player's company off the board.
  fastify.get('/api/admin/snow/market', adminOnly, async () => {
    const cfg = await marketCfg();
    const m = await readMarket(game.seasonKey());
    return {
      market: cfg, closed: !!m?.closed,
      stocks: m ? Object.values(m.stocks).filter((x) => !x.delisted).map((x) => ({ t: x.t, name: x.name, kind: x.kind, founder_name: x.founder_name || null, p: x.p, risk: mkt.risk(x) })) : [],
      busts: m?.busts || [],
      news: m?.news || [],
    };
  });
  // Σοφοκλέους Street Journal (services/snowPaper.js): preview tonight's page so far (?at=now) or
  // last night's (?at=last), and post last night's (or the final edition) by hand.
  fastify.get('/api/admin/snow/paper.png', adminOnly, async (req, reply) => {
    const cut = req.query.at === 'now' ? Date.now() : paper.dayStart(Date.now());
    const ed = await paper.edition(pool, { cut, ai: req.query.ai !== '0', getSetting });
    if (!ed) return reply.code(404).send({ error: 'No market to print yet.' });
    return reply.header('Cache-Control', 'no-store').header('X-Paper-Ai', ed.wd.ai ? '1' : '0').type('image/png').send(ed.png);
  });
  fastify.post('/api/admin/snow/paper/send', adminOnly, async (req, reply) => {
    const cut = paper.dayStart(Date.now());
    const ed = await paper.edition(pool, { cut, ai: req.body?.ai !== false, getSetting });
    if (!ed) return reply.code(404).send({ error: 'No edition to send yet.' });
    await setSetting(paper.LATCH, JSON.stringify(ed.latch));
    try {
      await paper.post(ed, { getSetting });
    } catch (e) {
      return reply.code(502).send({ error: `Discord: ${e.message}` });
    }
    return { ok: true, issue: ed.pg.issue, final: ed.pg.final, title: ed.wd.title, ai: !!ed.wd.ai };
  });
  fastify.post('/api/admin/snow/market', adminOnly, async (req, reply) => {
    const b = req.body || {};
    const season = game.seasonKey();
    // Hiding the market, or moving its opening to later, would strand everyone's snow inside it
    // (no request could reach it, no sweep would pay it out): refused while anyone holds anything.
    const stuck = async () => { const m = await readMarket(season); return !!m && !m.closed && mkt.held(m); };
    const STUCK = 'Players hold shares, follow accounts or dividends in the market: it can only close (set the close time to now) and pay them out.';
    if (b.clear === true) {
      if (await stuck()) return reply.code(409).send({ error: STUCK });
      await setSetting('snow_market', ''); mktCfgCache.at = 0; return { market: null };
    }
    if (b.open_ms !== undefined || b.close_ms !== undefined) {
      if (!Number.isInteger(b.open_ms) || !Number.isInteger(b.close_ms) || b.open_ms >= b.close_ms) return reply.code(400).send({ error: 'The market must open before it closes.' });
      if (b.close_ms > game.seasonEnd(season).getTime()) return reply.code(400).send({ error: 'The market must close before the season does.' });
      const m = await readMarket(season);
      if (m?.closed) return reply.code(409).send({ error: 'The market has already closed and paid everyone out.' });
      if (b.open_ms > Date.now() && (await stuck())) return reply.code(409).send({ error: STUCK });
      await setSetting('snow_market', JSON.stringify({ open_ms: b.open_ms, close_ms: b.close_ms }));
      mktCfgCache.at = 0;
      return { market: await marketCfg() };
    }
    if (b.shock || b.delist || b.bust) {
      const m0 = await readMarket(season);
      if (!m0 || m0.closed) return reply.code(409).send({ error: 'The market is not running.' });
      const S = await marketSignals(season);
      const out = await pokerTx(async (conn) => {
        const lk = await lockMarket(conn, season, S);
        const now = Date.now();
        marketTick(lk.m, S, now);
        if (b.shock) {
          const t = b.shock.t || null;
          const pct = Number(b.shock.pct);
          const text = String(b.shock.text || '').trim();
          if (t && !lk.m.stocks[t]) return { error: 'No such stock.' };
          if (!Number.isFinite(pct) || pct === 0 || Math.abs(pct) > 0.5) return { error: 'The move is -50% to +50%, not 0.' };
          if (!text) return { error: 'Write the headline.' };
          mkt.shock(lk.m, t, pct, text, now);
        } else if (b.bust) {
          if (!mkt.bankrupt(lk.m, String(b.bust), now)) return { error: 'No such stock on the board.' };
        } else {
          const paid = mkt.delist(lk.m, String(b.delist), now);
          if (!paid) return { error: 'Only a player company still on the board can be delisted.' };
          for (const r of paid) await marketPay(conn, season, r, 'delist', now);
        }
        await saveMarket(conn, season, lk);
        return { ok: true };
      });
      if (out.error) return reply.code(400).send({ error: out.error });
      return out;
    }
    return reply.code(400).send({ error: 'Nothing to do.' });
  });

  // ── The Haven (services/snowElysium.js) ──
  // Open from the day the union opens until the weekend closes (snow_strike open_ms .. close_ms): 404 before.
  // The house lives in stats.ely and is settled in withRow on every request, like the helpers.
  const elyHouse = (s) => (s.strike && ely.founded(s.stats.ely) && s.stats.ely.sid === s.strike.id ? s.stats.ely : null);
  const union = (s) => !!s.strike && s.stats.strike_dues === s.strike.id;
  const elyOut = (s, now) => {
    const h = elyHouse(s);
    return {
      open: ely.isOpen(s.strike, now), union: union(s),
      open_ms: s.strike.open_ms, close_ms: s.strike.close_ms, strike: { from_ms: s.strike.from_ms, until_ms: s.strike.until_ms, pay: ely.strikePay(s.strike) },
      house: h ? ely.describe(h, union(s), now, ely.momentAt(s.strike, now)) : null,
    };
  };
  fastify.get('/api/snow/ely', pre, async (req, reply) => {
    const res = await withRow(req.snow, (s, now) => {
      if (!s.strike || now < s.strike.open_ms || (!ely.isOpen(s.strike, now) && !elyHouse(s))) return { fail: { code: 404, error: 'Not found.' } };
      return { ely: elyOut(s, now) };
    });
    if (res.fail) return reply.code(res.fail.code).send({ error: res.fail.error });
    return { ...ely.catalog(), ...res.out.ely, balance: res.s.balance };
  });

  // { action, ... }: found | unlock {type} | build {type, f, x} | upgrade {room} | merge {room} | demolish {room}
  // | assign {id, room|null} | admit {id, gate?} | dismiss | evict {id} | collect {room} | rush {room} | fight {room, taps}
  // | claim {goal} | haven | flaw {flaw, take}. Taps (collect, fight) are not written to snow_events.
  const LOGGED = { found: 'ely_found', unlock: 'ely_unlock', build: 'ely_build', upgrade: 'ely_up', merge: 'ely_merge', demolish: 'ely_down', admit: 'ely_in', evict: 'ely_out', claim: 'ely_goal', rush: 'ely_rush', glenti: 'ely_glenti', kiosk: 'ely_kiosk', haven: 'ely_haven', flaw: 'ely_flaw', assign: 'ely_move' };
  const str = (v) => (typeof v === 'string' ? v.slice(0, 40) : null);
  fastify.post('/api/snow/ely', pre, async (req, reply) => {
    const b = req.body || {};
    const res = await withRow(req.snow, (s, now) => {
      if (!s.unlocked) return LOCKED;
      const fail = (code, error) => ({ fail: { code, error } });
      if (!ely.isOpen(s.strike, now)) return fail(404, 'Not found.');
      const h = elyHouse(s);
      if (b.action === 'found') {
        if (h) return fail(409, 'Το Haven σου υπάρχει ήδη.');
        const S = ely.foundS(s.balance); // every house starts small and grows with its Haven rating
        s.stats.ely = { ...ely.emptyHouse(S, now, `${req.snow.charId}:${s.strike.id}`), sid: s.strike.id };
        s.log('ely_found', 0, S);
        return {};
      }
      if (!h) return fail(409, 'Στήσε πρώτα το Haven σου.');
      const at = ely.momentAt(s.strike, now);
      const room = str(b.room);
      const id = str(b.id);
      let r;
      switch (b.action) {
        case 'unlock': r = ely.unlock(h, str(b.type), s.balance); break;
        case 'build': r = ely.build(h, str(b.type), Number(b.f), Number(b.x), s.balance, now); break;
        case 'upgrade': r = ely.upgrade(h, room, s.balance, now); break;
        case 'merge': r = ely.merge(h, room, now); break;
        case 'demolish': r = ely.demolish(h, room); break;
        case 'assign': r = ely.assign(h, id, b.room == null ? null : room); break;
        case 'admit': r = ely.admit(h, id, s.balance, union(s), now, b.gate === true); break;
        case 'dismiss': r = ely.dismiss(h); break;
        case 'evict': r = ely.evict(h, id); break;
        case 'collect': r = ely.collect(h, room, now); break;
        case 'rush': r = ely.rush(h, room, now, at); break;
        case 'glenti': r = ely.glenti(h, room, s.balance, now); break;
        case 'fight': r = ely.fight(h, room, b.taps, now); break;
        case 'claim': r = ely.claim(h, Number(b.goal), now); break;
        case 'kiosk': r = ely.kiosk(h, now); break;
        case 'haven': r = ely.raiseHaven(h, s.balance); break;
        case 'flaw': r = ely.flaw(h, str(b.flaw), b.take === true, s.balance); break;
        default: return fail(400, 'Unknown action.');
      }
      if (r.error) return fail(409, r.error);
      const cost = r.cost || r.fee || 0;
      s.balance -= cost;
      if (r.snow) { s.balance += r.snow; s.total += r.snow; } // collected snow, objectives and a flaw's price count as cleared
      const kind = b.action === 'flaw' && b.take !== true ? 'ely_buyoff' : LOGGED[b.action]; // taking a flaw pays, buying it off costs
      if (kind) s.log(kind, id || room || str(b.type) || str(b.flaw) || (b.action === 'claim' ? String(b.goal) : null), cost || r.snow || null);
      return { result: { incident: r.incident, done: r.done, snow: r.snow || 0, cost } };
    });
    if (res.fail) return send(reply, req.snow, res);
    return { ...(await view(req.snow, res.s, res.now, res.fresh)), ely: elyOut(res.s, res.now), result: res.out?.result };
  });

  // Keep my name out of the news bar's made-up gossip (real moments and the
  // board still show it). In withRow: a separate UPDATE of stats would be
  // overwritten by the next click flush.
  fastify.post('/api/snow/settings', pre, async (req, reply) => {
    if (typeof req.body?.no_gossip !== 'boolean') return reply.code(400).send({ error: 'Nothing to change.' });
    const res = await withRow(req.snow, (s) => {
      if (req.body.no_gossip) s.stats.no_gossip = true; else delete s.stats.no_gossip;
      return {};
    });
    return send(reply, req.snow, res);
  });

  // The live news bar (services/snowFeed.js): fetched when the window opens and
  // once a minute while it stays open.
  fastify.get('/api/snow/feed', pre, async (req) => {
    const [feed, g, days, cdays, sdays, mcfg] = await Promise.all([buildFeed(pool, req.snow), goalNow(), casinoDays(), carolDays(), skiDays(), marketCfg()]);
    if (mktTrading(mcfg, Date.now())) {
      // the market's own headlines among the others: companies only, never who traded
      const m = await readMarket(req.snow.season);
      const now = Date.now();
      // ... except ΕΣΠΑ (the admin, named on purpose): its last moves of the hour come first
      const verb = { buy: 'αγόρασε', sell: 'πούλησε', bond: 'αγόρασε ομόλογο' };
      const espa = (m?.feed || []).filter((f) => f.name === 'ΕΣΠΑ' && verb[f.kind] && now - f.ms < 3600e3).slice(0, 2)
        .map((f) => `Χρηματιστήριο: το ΕΣΠΑ ${verb[f.kind]} ${f.t} για ${big(f.snow)} χιόνι.`);
      const hl = [...espa, ...mkt.headlines(m, now)];
      feed.lines = feed.lines.flatMap((l, i) => (hl[i] ? [hl[i], l] : [l])).concat(hl.slice(feed.lines.length));
    }
    if (cdays.includes(game.athens(Date.now()).date)) {
      feed.lines = ['Κάλαντα απόψε! Πάρε το τρίγωνο και χτύπα τις πόρτες των havens της Αθήνας. Όσο καλύτερα τα πεις, τόσο μεγαλύτερο το κέρασμα.', ...feed.lines];
    }
    if (sdays.includes(game.athens(Date.now()).date)) {
      feed.lines = ['Καλή χρονιά! Ο ήλιος κατεβαίνει την Πάρνηθα πίσω από όποιον κάνει σκι. Ο τελευταίος πληρώνει τους καφέδες.',
        'Μάρτυρες είδαν έναν Θηριάνθρωπο με γυαλιά ηλίου να κάνει σκι στην Πάρνηθα, με τα χέρια στις τσέπες. «Χαλαρά», δήλωσε.', ...feed.lines];
    }
    if (casinoOpenOn(days, Date.now())) {
      // first in the news bar while Mike's Casino is open (only these lines say it exists)
      const bday = game.athens(Date.now()).md === '12-15';
      feed.lines = [bday
        ? "Ο Mike έχει γενέθλια και το Mike's Casino άνοιξε στην Πάρνηθα! Μόνο απόψε. Η μπάνκα κερδίζει πάντα. Σχεδόν."
        : "Mike's Casino άνοιξε στην Πάρνηθα! Μόνο απόψε. Η μπάνκα κερδίζει πάντα. Σχεδόν.",
      'Έκτακτο: χιονισμένοι Kindred ανεβαίνουν στην Πάρνηθα. Λένε ότι ο Handro Giovanni μοιράζει blackjack και δεν χαμογελάει ποτέ.', ...feed.lines];
    }
    const k = await strikeNow();
    if (k && Date.now() >= k.open_ms && Date.now() < k.close_ms + 3600e3) {
      const pct = (x) => `${Math.round(x * 100)}%`;
      const when = new Intl.DateTimeFormat('el-GR', { weekday: 'long', hour: '2-digit', minute: '2-digit', timeZone: 'Europe/Athens' }).format(new Date(k.from_ms));
      feed.lines = Date.now() < k.from_ms ? [
        `Απεργία των Helpers: ${when}! Ζητούν αύξηση, ζεστό καφέ και να πάνε στο περίφημο Ηλύσιο του Κίωνα Φραγκαή. Το Σωματείο γράφει μέλη, και όσο περισσότερα είναι, τόσο καλύτερα πληρώνεται η απεργία.`,
        'Βρυκόλακες, θεοί του Ολύμπου, Καλικάντζαροι και ο Άγιος Βασίλης μαζεύτηκαν στην Αθήνα για να μαζέψουν χιόνι. Στήσε το Haven σου και διάλεξε ποιους θα αφήσεις να μείνουν μαζί. Προσοχή: ο Βρυκόλακας και ο Λυκάνθρωπος δεν μένουν ποτέ στο ίδιο σπίτι.',
        'Φήμες λένε ότι στο Ηλύσιο του Κίωνα Φραγκαή θα πάει και η Γαριφαλιά Καληφώνη. Όχι η Κασσιφώνη. Άλλη Καληφώνη, άλλος άνθρωπος, και όποιος τις μπερδέψει θα το μάθει.',
        `Σωματείο Helpers: ${k.members} μέλη από ${k.players} παίκτες (${pct(k.share)}). Στο 25% η απεργία πληρώνει ${pct(game.STRIKE_TIERS[0].pay)}, στο 50% ${pct(game.STRIKE_TIERS[1].pay)}, στο 75% ${pct(game.STRIKE_TIERS[2].pay)}.`,
        ...feed.lines,
      ] : Date.now() < k.until_ms ? [
        `ΑΠΕΡΓΙΑ! Οι Helpers κατέβηκαν στο Ηλύσιο του Κίωνα Φραγκαή και δεν δουλεύει κανείς. Αποζημίωση απεργίας: ${pct(k.pay)} της παραγωγής. Κλικ και κάλαντα δουλεύουν κανονικά.`,
        'Στα Haven της πόλης οι ένοικοι απεργούν μαζί με τους Helpers, και με όλη την πόλη μέσα σπάνε πράγματα μιάμιση φορά πιο γρήγορα. Οι επισκευές περιμένουν το τέλος της απεργίας.',
        'Έκτακτο από την Ομοσπονδία Helpers: «Το χιόνι θα το μαζέψει όποιος έχει μπράτσα.» Στο Ηλύσιο σερβίρεται ήδη το πρώτο κρασί.',
        ...feed.lines,
      ] : ['Η απεργία των Helpers τελείωσε και οι Helpers γύρισαν στις δουλειές τους. Το Σωματείο μοιράζει το ταμείο στα μέλη του.', ...feed.lines];
    }
    if (!g) return { ...feed, goal: null };
    const [progress, [[row]]] = await Promise.all([
      goalProgress(g, req.snow.season),
      pool.query('SELECT stats FROM snow_game WHERE season = ? AND character_id = ?', [req.snow.season, req.snow.charId]),
    ]);
    const claimed = game.parseStats(row?.stats).goal_claimed === g.id;
    return { ...feed, goal: { title: g.title, target: g.target, progress, until_ms: g.until_ms, reward_min: g.reward_min, done: progress >= g.target, claimed } };
  });

  // The city goal reached: each player claims its reward once (minutes of their
  // own production, spendable, never on the board, like a gift).
  fastify.post('/api/snow/goal/claim', pre, async (req, reply) => {
    const g = await goalNow();
    const done = g && (await goalProgress(g, req.snow.season)) >= g.target;
    const res = await withRow(req.snow, (s) => {
      if (!s.unlocked) return LOCKED;
      if (!done) return { fail: { code: 409, error: 'The city has not cleared enough snow yet.' } };
      if (s.stats.goal_claimed === g.id) return { fail: { code: 409, error: 'You already took your share.' } };
      const amount = Math.max(1000, Math.round(game.perSec(s) * g.reward_min * 60));
      s.balance += amount;
      s.stats.goal_claimed = g.id;
      s.log('goal', g.id, amount);
      return { reward: amount };
    });
    return send(reply, req.snow, res, res.out ? { reward: res.out.reward } : {});
  });

  // The Helpers' strike: join the union while it is open (dues = a share of your snow, kept until the
  // strike is over), then take the dues back plus the union's share once it has ended. Balance only,
  // like gifts: never the board total.
  fastify.post('/api/snow/strike/join', pre, async (req, reply) => {
    if (req.snow.practice || req.snow.admin) return reply.code(403).send({ error: 'Storyteller snow stays with the Storytellers.' });
    const res = await withRow(req.snow, (s, now) => {
      if (!s.unlocked) return LOCKED;
      const k = s.strike;
      if (!k || now < k.open_ms || now >= k.from_ms) return { fail: { code: 409, error: 'The union is not taking members now.' } };
      if (s.stats.strike_dues === k.id) return { fail: { code: 409, error: 'You are already a member.' } };
      const dues = Math.floor(s.balance * game.STRIKE_DUES_SHARE);
      if (dues < game.STRIKE_DUES_MIN) return { fail: { code: 409, error: `Dues are ${Math.round(game.STRIKE_DUES_SHARE * 100)}% of your snow, at least ${game.STRIKE_DUES_MIN}.` } };
      s.balance -= dues;
      s.stats.strike_dues = k.id;
      s.stats.strike_paid = dues;
      s.log('dues', k.id, dues);
      return {};
    });
    strikeCache.at = 0;
    return send(reply, req.snow, res);
  });
  fastify.post('/api/snow/strike/claim', pre, async (req, reply) => {
    const res = await withRow(req.snow, (s, now) => {
      const k = s.strike;
      if (!k || now < k.until_ms) return { fail: { code: 409, error: 'The strike is not over yet.' } };
      if (s.stats.strike_dues !== k.id) return { fail: { code: 409, error: 'You did not join the union.' } };
      if (s.stats.strike_claimed === k.id) return { fail: { code: 409, error: 'You already took it.' } };
      const amount = game.strikeRefund(Number(s.stats.strike_paid) || 0, k.share);
      s.balance += amount;
      s.stats.strike_claimed = k.id;
      s.log('strike', k.id, amount);
      return { reward: amount };
    });
    return send(reply, req.snow, res, res.out ? { reward: res.out.reward } : {});
  });

  // Admin > Snow: set/clear the strike (times in ms; keeps its id, and so its members, when only the times change).
  fastify.post('/api/admin/snow/strike', adminOnly, async (req, reply) => {
    const b = req.body || {};
    if (b.clear === true) { await setSetting('snow_strike', ''); strikeCache.at = 0; return { strike: null }; }
    const times = { open_ms: b.open_ms, from_ms: b.from_ms, until_ms: b.until_ms, close_ms: b.close_ms ?? b.until_ms };
    if (!Object.values(times).every(Number.isInteger) || !(times.open_ms < times.from_ms && times.from_ms < times.until_ms && times.until_ms <= times.close_ms)) {
      return reply.code(400).send({ error: 'Times must run in order: union opens, strike starts, strike ends, games close.' });
    }
    if (times.until_ms - times.from_ms > 48 * 3600e3) return reply.code(400).send({ error: 'A strike lasts at most 48 hours.' });
    if (times.close_ms > game.seasonEnd(game.seasonKey()).getTime()) return reply.code(400).send({ error: 'The games must close before the season does.' });
    const old = game.parseStrike(await getSetting('snow_strike', ''));
    await setSetting('snow_strike', JSON.stringify({ id: old?.id || `strike-${Date.now()}`, ...times }));
    strikeCache.at = 0;
    return { strike: await strikeNow() };
  });

  // Admin > Snow: start/stop a live event, set/clear the city goal.
  fastify.get('/api/admin/snow/live', adminOnly, async () => {
    const now = Date.now();
    const [live, g, strike, market] = await Promise.all([liveNow(), goalNow(), strikeNow(), marketCfg()]);
    return {
      strike,
      market, // the stock market's times, for the admin Calendar
      events: Object.entries(game.LIVE).map(([kind, x]) => ({ kind, ...x })),
      max_min: game.LIVE_MAX_MIN,
      live: liveOut(live, now),
      goal: g ? { ...g, progress: await goalProgress(g, game.seasonKey()) } : null,
      season_ends_ms: game.seasonEnd(game.seasonKey()).getTime(),
    };
  });
  fastify.post('/api/admin/snow/live', adminOnly, async (req, reply) => {
    const { kind, minutes } = req.body || {};
    const now = Date.now();
    if (kind === null) {
      const live = await liveNow();
      if (live && live.until_ms > now) await setSetting('snow_live', JSON.stringify({ ...live, until_ms: now }));
    } else {
      if (!game.LIVE[kind]) return reply.code(400).send({ error: 'Unknown event.' });
      if (!Number.isInteger(minutes) || minutes < 1 || minutes > game.LIVE_MAX_MIN) return reply.code(400).send({ error: `Minutes: 1 to ${game.LIVE_MAX_MIN}.` });
      if (!game.seasonOpen(now)) return reply.code(409).send({ error: 'The season is over.' });
      await setSetting('snow_live', JSON.stringify({ id: `${kind}-${now}`, kind, from_ms: now, until_ms: now + minutes * 60000 }));
    }
    liveCache.at = 0;
    bannerEmitter.emit('update');
    return { live: liveOut(await liveNow(), Date.now()) };
  });
  fastify.post('/api/admin/snow/goal', adminOnly, async (req, reply) => {
    const b = req.body || {};
    if (b.clear === true) { await setSetting('snow_goal', ''); return { goal: null }; }
    const now = Date.now();
    const title = String(b.title || '').trim().slice(0, 80);
    const target = Number(b.target);
    const until = now + Number(b.hours) * 3600e3;
    if (!title) return reply.code(400).send({ error: 'Give the goal a name.' });
    if (!Number.isFinite(target) || target <= 0 || target > 1e30) return reply.code(400).send({ error: 'The target must be a positive amount of snow.' });
    if (!Number.isInteger(b.reward_min) || b.reward_min < 1 || b.reward_min > 240) return reply.code(400).send({ error: 'Reward: 1 to 240 minutes of production.' });
    if (!Number.isInteger(b.hours) || b.hours < 1) return reply.code(400).send({ error: 'Hours: at least 1.' });
    if (until > game.seasonEnd(game.seasonKey()).getTime()) return reply.code(400).send({ error: 'The goal must end before the season does.' });
    const g = { id: `goal-${now}`, title, target, reward_min: b.reward_min, from_ms: now, until_ms: until };
    await setSetting('snow_goal', JSON.stringify(g));
    return { goal: { ...g, progress: 0 } };
  });

  // Every active character but you. `playing` = unlocked the game this season,
  // the only ones snow can be sent to (gifts and wills); the rest are listed so
  // everyone is visible.
  fastify.get('/api/snow/players', pre, async (req) => {
    const [rows] = await pool.query(
      `SELECT c.id, c.name, COALESCE(g.last_golden_at IS NOT NULL, 0) AS playing
         FROM ${game.CHARS_SQL} c LEFT JOIN snow_game g ON g.character_id = c.id AND g.season = ?
        WHERE ${game.activeSql()} AND c.id <> ?
        ORDER BY c.name`,
      [req.snow.season, req.snow.charId]
    );
    return { players: rows.map((r) => ({ id: r.id, name: r.name, playing: !!r.playing })) };
  });

  // Send snow: up to GIFT_MAX_SHARE of your snow, once per cooldown; ΑΑΔΕ keeps
  // GIFT_TAX. Lands in the recipient's balance only, never their board total.
  fastify.post('/api/snow/gift', pre, async (req, reply) => {
    const to = Number(req.body?.to);
    const amount = Math.floor(Number(req.body?.amount));
    const secret = req.body?.secret === true; // secret admirer: the receiver is never shown who
    const note = typeof req.body?.note === 'string' ? req.body.note.trim().slice(0, 200) : ''; // optional comment shown to the receiver
    const espa = !!req.snow.aade; // ΕΣΠΑ gives any amount, any time, untaxed, out of nothing (user 12-21)
    if ((req.snow.practice || req.snow.admin) && !espa) return reply.code(403).send({ error: 'Storyteller snow stays with the Storytellers.' });
    if (!Number.isInteger(to) || (to <= 0 && to !== game.THYMIOS.id) || to === req.snow.charId) return reply.code(400).send({ error: 'Pick someone else.' }); // Θύμιος (ST Kikos) sends and receives like a player; other admins do neither (user 12-15)
    if (!Number.isFinite(amount) || amount < game.GIFT_MIN || (espa && amount > 1e15)) return reply.code(400).send({ error: `Send at least ${game.GIFT_MIN} snow.` });
    const res = await withRow(req.snow, async (s, now, conn) => {
      if (!s.unlocked) return LOCKED;
      if (!espa && (Number(s.stats.gift_ms) || 0) + game.GIFT_COOLDOWN_SECS * 1000 > now) return { fail: { code: 429, error: 'One gift an hour.' } };
      if (!espa && amount > Math.floor(s.balance * game.GIFT_MAX_SHARE)) return { fail: { code: 409, error: `You can send at most ${Math.round(game.GIFT_MAX_SHARE * 100)}% of your snow.` } };
      const landed = espa ? amount : Math.floor(amount * (1 - game.GIFT_TAX));
      const [r] = await conn.query(
        `UPDATE snow_game g JOIN ${game.CHARS_SQL} c ON c.id = g.character_id
            SET g.balance = g.balance + ?
          WHERE g.season = ? AND g.character_id = ? AND g.last_golden_at IS NOT NULL AND ${game.activeSql()}`,
        [landed, req.snow.season, to]
      );
      if (!r.affectedRows) return { fail: { code: 404, error: 'They have not found the snow game yet.' } };
      if (!espa) { // ΕΣΠΑ's gifts leave no trace in its save: no balance, no hourly clock, no gift count, no news line
        s.balance -= amount;
        s.stats.gift_ms = now;
        game.bump(s, 'gifts');
        s.log(secret ? 'gift_secret' : 'gift', to, amount); // a secret admirer never reaches the news bar ("X sent someone snow" would name them)
      }
      await conn.query(
        'INSERT INTO snow_gifts (season, from_char, to_char, amount, landed, secret, note, at_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        [req.snow.season, req.snow.charId, to, amount, landed, secret ? 1 : 0, note || null, utc(now)]
      );
      await payAade(conn, req.snow.season, amount - landed);
      return { landed };
    });
    return send(reply, req.snow, res, res.out ? { landed: res.out.landed } : {});
  });

  // Finished seasons' top 3 (seasonFinished: the board closed on 8 January),
  // ranked among characters that weren't hidden. Past podiums are history:
  // the active-player filter doesn't re-rank them when a character dies later.
  // One query for the court's champions list and the profile badge.
  async function pastChampions() {
    const [rows] = await pool.query(
      `SELECT season, character_id, name, total, rnk FROM (
         SELECT g.season, g.character_id, c.name, g.total,
                ROW_NUMBER() OVER (PARTITION BY g.season ORDER BY g.total DESC, g.character_id) AS rnk
           FROM snow_game g JOIN ${game.CHARS_SQL} c ON c.id = g.character_id
          WHERE g.total > 0 AND COALESCE(c.is_hidden, 0) = 0 AND ${game.notAdminSql()}
       ) t WHERE rnk <= 3 ORDER BY season DESC, total DESC`
    );
    return rows.filter((r) => game.seasonFinished(r.season)).map((r) => ({ ...r, rnk: Number(r.rnk), total: Number(r.total) }));
  }

  // A character's snow podiums, for the badge on their character page. Any
  // logged-in user can see it, also after the season (no snow gate).
  fastify.get('/api/snow/champion/:charId', { preHandler: [authRequired] }, async (req) => {
    const id = Number(req.params.charId);
    return { podiums: (await pastChampions()).filter((r) => r.character_id === id).map((r) => ({ season: r.season, rank: r.rnk })) };
  });

  // The court: clan totals this season, and past seasons' top 3 (names only,
  // hidden characters never counted).
  fastify.get('/api/snow/court', pre, async (req) => {
    const [clans] = await pool.query(
      `SELECT c.clan, SUM(g.total) AS total, COUNT(*) AS players
         FROM snow_game g JOIN ${game.CHARS_SQL} c ON c.id = g.character_id
        WHERE g.season = ? AND g.total > 0 AND ${game.scoredSql()} AND c.clan IS NOT NULL AND c.clan <> ''
        GROUP BY c.clan ORDER BY total DESC`,
      [req.snow.season]
    );
    const past = await pastChampions();
    const champions = [];
    for (const p of past) {
      let row = champions.find((c) => c.season === p.season);
      if (!row) champions.push(row = { season: p.season, top: [] });
      row.top.push({ name: p.name, total: Number(p.total) });
    }
    return {
      clans: clans.map((c) => ({ clan: c.clan, total: Number(c.total), players: Number(c.players) })),
      champions,
    };
  });

  // Name pools that personalise the window (SnowGame.jsx re-rolls a random
  // one on every purchase): ghouls and mortal retainers from the whole game,
  // and Tremere only as visible as the Camarilla roster already makes them
  // (not hidden, not gone). First names only, never who owns them. Fetched
  // once per window open, not on every click.
  fastify.get('/api/snow/flavor', pre, async () => {
    const first = (n) => String(n || '').trim().split(/\s+/)[0];
    // Placeholder/test sheets ("test", "asdf", "Retainer 1") are not names. Unicode-aware
    // (the u flag, \p{L}): plain \W counts Greek letters as non-word, which once
    // threw out every Greek name and left only the few in Latin letters.
    const junk = /^(test[\p{L}\p{N}]*|asdf[\p{L}\p{N}]*|qwe[\p{L}\p{N}]*|xxx+|dummy|sample|retainer|ghoul|npc|new|untitled|name|[^\p{L}\p{N}]*|.)$/iu;
    const uniq = (list) => [...new Set(list.map(first).filter((n) => n && !junk.test(n)))].slice(0, 60);
    const [rets] = await pool.query(
      `SELECT r.name, JSON_EXTRACT(r.sheet, '$.isGhoul') = true AS ghoul FROM retainers r
        WHERE EXISTS (
          SELECT 1 FROM characters c WHERE ${game.activeSql()} AND (c.id IN (r.character_id, r.domitor_character_id)
            OR c.id IN (SELECT m.character_id FROM coterie_members m WHERE m.coterie_id = r.coterie_id)))`
    );
    const [tremere] = await pool.query(
      `SELECT c.name FROM characters c WHERE c.clan = 'Tremere' AND ${game.activeSql()}
       UNION SELECT name FROM npcs WHERE clan = 'Tremere' AND COALESCE(is_hidden, 0) = 0 AND COALESCE(is_deceased, 0) = 0`
    );
    // The ticker's live lines: public NPCs by name, the latest public news
    // headlines and the latest rumour titles. Titles only: rumours never say who.
    const [npcs] = await pool.query('SELECT name FROM npcs WHERE COALESCE(is_hidden, 0) = 0 AND COALESCE(is_deceased, 0) = 0');
    const [news] = await pool.query(
      `SELECT title FROM news_entries WHERE type = 'news' AND COALESCE(is_private, 0) = 0 AND title <> '' ORDER BY id DESC LIMIT 8`
    );
    const [rumors] = await pool.query("SELECT title FROM rumors WHERE title <> '' ORDER BY id DESC LIMIT 8");
    const clip = (t) => { const x = String(t).replace(/\s+/g, ' ').trim(); return x.length > 80 ? `${x.slice(0, 77)}...` : x; };
    return {
      npcs: npcs.map((r) => String(r.name).trim()).filter(Boolean).slice(0, 40),
      headlines: news.map((r) => clip(r.title)),
      rumors: rumors.map((r) => clip(r.title)),
      ghouls: uniq(rets.filter((r) => Number(r.ghoul) === 1).map((r) => r.name)),
      retainers: uniq(rets.filter((r) => Number(r.ghoul) !== 1).map((r) => r.name)),
      tremere: uniq(tremere.map((r) => r.name)),
    };
  });
};
