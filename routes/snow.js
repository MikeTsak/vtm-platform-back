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
const { buildSnowStats } = require('../services/snowStats');
const { buildFeed } = require('../services/snowFeed');

const AWAY_REPORT_SECS = 300; // "while you were away" shows after 5 minutes gone

module.exports = async function (fastify, opts) {
  const { pool, authRequired, requireAdmin } = opts;

  // Admin > Snow: the season in stat cards (services/snowStats.js) plus the switch state.
  fastify.get('/api/admin/snow/stats', { preHandler: [authRequired, requireAdmin] }, async () => ({
    enabled: (await getSetting('snow_enabled', 'false')) === 'true',
    season_open: game.seasonOpen(),
    ...(await buildSnowStats(pool)),
  }));

  const gate = async (req, reply) => {
    if (!game.seasonOpen()) return reply.code(403).send({ error: 'The snow season is over. See you in December.' });
    if ((await getSetting('snow_enabled', 'false')) !== 'true') {
      return reply.code(403).send({ error: 'The snow has stopped falling.' });
    }
    const [[ch]] = await pool.query('SELECT id, is_hidden FROM characters WHERE user_id = ? ORDER BY id LIMIT 1', [req.user.id]);
    // Admins have no character: they get a practice row keyed -user_id, which no
    // board/clan/gift query can reach (they all JOIN characters), and can't gift.
    if (!ch && !isAdmin(req.user)) return reply.code(403).send({ error: 'You need a character to play.' });
    req.snow = ch
      ? { season: game.seasonKey(), charId: ch.id, hidden: !!ch.is_hidden || isAdmin(req.user), admin: isAdmin(req.user) } // admin snow never ranks or counts
      : { season: game.seasonKey(), charId: -req.user.id, hidden: true, practice: true };
    if (ch) await adoptRetiredSave(req.user.id, req.snow);
    await pool.query('INSERT IGNORE INTO snow_game (season, character_id) VALUES (?, ?)', [req.snow.season, req.snow.charId]);
  };
  // The snow save belongs to the player, not the character: when a character
  // dies or retires (services/characterRetirement.js frees characters.user_id
  // and sets retired_user_id), the player's next character takes the old save
  // over the first time it opens the game, and a restore moves it back the
  // same way. Only into an empty, locked row; the guarded DELETE and UPDATE
  // IGNORE make two racing requests harmless (the loser changes nothing, and a
  // half-done move finishes on the next request).
  async function adoptRetiredSave(userId, { season, charId }) {
    const [[mine]] = await pool.query('SELECT total, (last_golden_at IS NOT NULL) AS unlocked FROM snow_game WHERE season = ? AND character_id = ?', [season, charId]);
    if (mine && (mine.unlocked || Number(mine.total) > 0)) return;
    const [[old]] = await pool.query(
      `SELECT g.character_id FROM snow_game g JOIN characters c ON c.id = g.character_id
        WHERE g.season = ? AND c.retired_user_id = ? AND c.user_id IS NULL AND c.id <> ? AND (g.last_golden_at IS NOT NULL OR g.total > 0)
        ORDER BY g.total DESC LIMIT 1`,
      [season, userId, charId]
    );
    if (!old) return;
    if (mine) {
      const [del] = await pool.query('DELETE FROM snow_game WHERE season = ? AND character_id = ? AND last_golden_at IS NULL AND total = 0', [season, charId]);
      if (!del.affectedRows) return;
    }
    const [moved] = await pool.query('UPDATE IGNORE snow_game SET character_id = ? WHERE season = ? AND character_id = ?', [charId, season, old.character_id]);
    if (!moved.affectedRows) return;
    for (const t of ['snow_events', 'snow_activity']) {
      await pool.query(`UPDATE IGNORE ${t} SET character_id = ? WHERE season = ? AND character_id = ?`, [charId, season, old.character_id]);
    }
  }
  const pre = { preHandler: [authRequired, gate] };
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
  // Snow cleared by active players since the goal started (by the hour, so the
  // goal's first hour counts whole), up to its deadline.
  async function goalProgress(g, season) {
    const hour = (ms) => new Date(Math.floor(ms / 3600e3) * 3600e3).toISOString().slice(0, 19).replace('T', ' ');
    const [[{ p }]] = await pool.query(
      `SELECT COALESCE(SUM(a.snow), 0) AS p FROM snow_activity a JOIN characters c ON c.id = a.character_id
        WHERE a.season = ? AND a.hour_utc >= ? AND a.hour_utc < ? AND ${game.activeSql()}`,
      [season, hour(g.from_ms), hour(g.until_ms + 3600e3 - 1)]
    );
    return Number(p) || 0;
  }

  async function withRow(ids, act) {
    const live = await liveNow(); // before the connection: never await the pool while holding one
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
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
        since_golden: num(r.since_golden), golden_now: false, live,
      };
      const events = [];
      s.log = (kind, ref = null, amount = null) => events.push([kind, ref == null ? null : String(ref).slice(0, 32), amount]);
      const before = { total: s.total, clicks: game.stat(s, 'clicks'), play: game.stat(s, 'play_s') };
      // Helpers only work once the game is unlocked.
      const made = s.unlocked ? game.produced(s, now, live) : { secs: 0, amount: 0 };
      s.balance += made.amount;
      s.total += made.amount;
      if (s.unlocked) { s.tick_ms = now; game.noteNight(s, now); game.notePlay(s, now); }
      const repaired = game.repairPotency(s);
      if (repaired) s.log('repair', 'potency', repaired);

      const out = (await act(s, now, conn)) || {};
      if (out.fail) { await conn.rollback(); return { fail: out.fail }; }
      if (made.secs >= game.offlineCap(s)) s.stats.long_sleep = 1;
      const fresh = s.unlocked ? game.checkAchievements(s, now) : [];
      for (const id of fresh) s.log('badge', id);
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
          [events.map(([kind, ref, amount]) => [ids.season, ids.charId, kind, ref, amount, new Date(now).toISOString().slice(0, 23).replace('T', ' ')])]
        );
      }
      const d = {
        clicks: Math.round(game.stat(s, 'clicks') - before.clicks),
        play: Math.floor(game.stat(s, 'play_s')) - Math.floor(before.play), // whole seconds, telescoping: no fraction is lost
        snow: Math.max(0, s.total - before.total),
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

  async function view(ids, s, now, fresh = []) {
    const [board] = await pool.query(
      `SELECT g.character_id, g.total, g.tool, c.name
         FROM snow_game g JOIN characters c ON c.id = g.character_id
        WHERE g.season = ? AND g.total > 0 AND ${game.activeSql()}
        ORDER BY g.total DESC, g.character_id`, // everyone in play, not just a top 10 (user 12-15)
      [ids.season]
    );
    const [[{ ahead }]] = await pool.query(
      `SELECT COUNT(*) AS ahead FROM snow_game g JOIN characters c ON c.id = g.character_id
        WHERE g.season = ? AND g.total > ? AND ${game.activeSql()}`,
      [ids.season, s.total]
    );
    const buff = game.buffActive(s, now);
    const advent = game.adventToday(now);
    const giftWait = Math.max(0, Math.ceil(((Number(s.stats.gift_ms) || 0) + game.GIFT_COOLDOWN_SECS * 1000 - now) / 1000));
    return {
      season: ids.season,
      unlocked: s.unlocked,
      balance: s.balance,
      total: s.total,
      tool: s.tool,
      per_sec: game.perSec(s) * game.factorAt(s, now, game.eventDay(now) ? now : null, s.live),
      live: liveOut(s.live, now),
      per_click: game.perClick(s, now),
      mult: game.mult(s),
      buff: buff ? { kind: buff, name: game.BUFFS[buff].name, left_ms: s.buff_until_ms - now } : null,
      hunger: game.hungerNow(s, now),
      hunger_max: game.HUNGER_MAX,
      hunger_per_click: game.HUNGER_PER_CLICK,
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
      perks: game.PERKS.map((x) => ({ ...x, owned: game.hasPerk(s, x.id) })),
      offline_hours: game.offlineCap(s) / 3600,
      gift_wait_s: giftWait,
      gift_max: Math.floor(s.balance * game.GIFT_MAX_SHARE),
      gift_min: game.GIFT_MIN,
      gift_tax: game.GIFT_TAX,
      tools: game.TOOLS,
      next_tool_price: game.nextToolPrice(s.tool),
      helpers: game.HELPERS.map((h) => ({
        ...h, owned: s.helpers[h.id], price: game.helperPrice(h.id, s.helpers[h.id]), mult: game.helperMult(h.id, s.upgrades),
      })),
      // upgrades the player can see: bought, or unlocked by owning enough
      upgrades: game.UPGRADES
        .filter((u) => s.upgrades.includes(u.id) || s.helpers[u.helper] >= u.at)
        .map((u) => ({ ...u, owned: s.upgrades.includes(u.id) })),
      // an unearned secret badge shows nothing but that it exists
      achievements: game.ACHIEVEMENTS.map(({ test, ...a }) => {
        const earned = s.achievements.includes(a.id);
        return a.secret && !earned ? { id: a.id, secret: true, name: '???', desc: 'A secret badge.', earned } : { ...a, earned };
      }),
      blood_bonus: game.bloodBonus(s),
      fresh_achievements: fresh,
      max_cps: game.MAX_CPS,
      board: board.map((b, i) => ({ rank: i + 1, name: b.name, total: Number(b.total), tool: Number(b.tool), me: b.character_id === ids.charId })),
      my_rank: s.total > 0 && !ids.hidden ? Number(ahead) + 1 : null,
      hidden: ids.hidden, // a hidden character plays unranked
      practice: !!ids.practice, // admin without a character
      no_gossip: !!s.stats.no_gossip, // kept out of the news bar's made-up gossip
    };
  }

  const send = async (reply, ids, res, extra = {}) => {
    if (res.fail) {
      const r = await withRow(ids, () => {}); // a fresh view so the screen can correct itself
      return reply.code(res.fail.code).send({ error: res.fail.error, ...(await view(ids, r.s, r.now)) });
    }
    return { ...extra, ...(await view(ids, res.s, res.now, res.fresh)) };
  };

  fastify.get('/api/snow/me', pre, async (req, reply) => {
    const res = await withRow(req.snow, () => {});
    const away = res.made.secs >= AWAY_REPORT_SECS && res.made.amount >= 1
      ? { secs: Math.round(res.made.secs), amount: res.made.amount } : null;
    return send(reply, req.snow, res, { away });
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

  // { kind: 'helper', id } | { kind: 'tool' } | { kind: 'upgrade', id }
  fastify.post('/api/snow/buy', pre, async (req, reply) => {
    const { kind, id } = req.body || {};
    const res = await withRow(req.snow, (s) => {
      if (!s.unlocked) return LOCKED;
      let price;
      if (kind === 'helper' && game.HELPER_IDS.has(id)) price = game.helperPrice(id, s.helpers[id]);
      else if (kind === 'tool') price = game.nextToolPrice(s.tool);
      else if (kind === 'upgrade' && game.UPGRADE_BY_ID.has(id)) {
        const u = game.UPGRADE_BY_ID.get(id);
        if (s.upgrades.includes(id)) return { fail: { code: 409, error: 'Already bought.' } };
        if (s.helpers[u.helper] < u.at) return { fail: { code: 409, error: `Own ${u.at} of that helper first.` } };
        price = u.price;
      } else return { fail: { code: 400, error: 'Unknown item.' } };
      if (price == null) return { fail: { code: 409, error: 'You already have the best tool.' } };
      if (s.balance < price) return { fail: { code: 409, error: 'Not enough snow for that yet.' } };
      s.balance -= price;
      s.log(kind, kind === 'tool' ? game.TOOLS[s.tool + 1]?.id : id, price);
      if (kind === 'tool') s.tool += 1;
      else if (kind === 'upgrade') s.upgrades.push(id);
      else s.helpers[id] += 1;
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
        ? { kind: 'lucky', amount: Math.max(game.LUCKY_MIN, Math.round(game.perSec(s) * game.LUCKY_SECS * game.RAIN_LUCKY_SHARE)) }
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
        s.halt_until_ms = Math.max(Number(s.halt_until_ms) || 0, now + game.BREACH_HALT_SECS * 1000);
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
  // The season total (the board) is kept.
  fastify.post('/api/snow/diablerie', pre, async (req, reply) => {
    const res = await withRow(req.snow, (s, now) => {
      if (!s.unlocked) return LOCKED;
      const next = game.prestigeFor(s.total);
      if (next <= s.prestige) return { fail: { code: 409, error: 'Not enough blood for Diablerie yet.' } };
      const keep = game.hasPerk(s, 'keep_helpers') ? 0.05 : 0;
      const helpers = game.parseHelpers(Object.fromEntries(Object.entries(s.helpers).map(([id, n]) => [id, Math.floor(n * keep)])));
      Object.assign(s, {
        prestige: next, blood: s.blood + (next - s.prestige), balance: 0, tool: game.startTool(s), helpers, upgrades: [],
        buff: null, buff_until_ms: null, hunger: 0, hunger_ms: now, beast_until_ms: null, halt_until_ms: null,
      });
      s.log('diablerie', next, s.total);
      return {};
    });
    return send(reply, req.snow, res);
  });

  // The Blood Bond shop: spend Diablerie levels (blood) on permanent perks.
  fastify.post('/api/snow/perk', pre, async (req, reply) => {
    const perk = game.PERK_BY_ID.get(String(req.body?.id || ''));
    if (!perk) return reply.code(400).send({ error: 'No such perk.' });
    const res = await withRow(req.snow, (s) => {
      if (!s.unlocked) return LOCKED;
      if (game.hasPerk(s, perk.id)) return { fail: { code: 409, error: 'Already bonded.' } };
      if (perk.needs && !game.hasPerk(s, perk.needs)) return { fail: { code: 409, error: `Needs ${game.PERK_BY_ID.get(perk.needs).name} first.` } };
      if (s.blood < perk.cost) return { fail: { code: 409, error: 'Not enough blood.' } };
      s.blood -= perk.cost;
      s.perks.push(perk.id);
      s.log('perk', perk.id, perk.cost);
      s.tool = Math.max(s.tool, game.startTool(s)); // a starting tool counts from now
      return {};
    });
    return send(reply, req.snow, res);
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
    const [feed, g] = await Promise.all([buildFeed(pool, req.snow), goalNow()]);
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

  // Admin > Snow: start/stop a live event, set/clear the city goal.
  const adminOnly = { preHandler: [authRequired, requireAdmin] };
  fastify.get('/api/admin/snow/live', adminOnly, async () => {
    const now = Date.now();
    const [live, g] = await Promise.all([liveNow(), goalNow()]);
    return {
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

  // Players you can gift: unlocked this season, not hidden, not you.
  fastify.get('/api/snow/players', pre, async (req) => {
    const [rows] = await pool.query(
      `SELECT c.id, c.name FROM snow_game g JOIN characters c ON c.id = g.character_id
        WHERE g.season = ? AND g.last_golden_at IS NOT NULL AND ${game.activeSql()} AND c.id <> ?
        ORDER BY c.name`,
      [req.snow.season, req.snow.charId]
    );
    return { players: rows };
  });

  // Send snow: up to GIFT_MAX_SHARE of your snow, once per cooldown; ΑΑΔΕ keeps
  // GIFT_TAX. Lands in the recipient's balance only, never their board total.
  fastify.post('/api/snow/gift', pre, async (req, reply) => {
    const to = Number(req.body?.to);
    const amount = Math.floor(Number(req.body?.amount));
    if (req.snow.practice || req.snow.admin) return reply.code(403).send({ error: 'Storyteller snow stays with the Storytellers.' });
    if (!Number.isInteger(to) || to <= 0 || to === req.snow.charId) return reply.code(400).send({ error: 'Pick someone else.' });
    if (!Number.isFinite(amount) || amount < game.GIFT_MIN) return reply.code(400).send({ error: `Send at least ${game.GIFT_MIN} snow.` });
    const res = await withRow(req.snow, async (s, now, conn) => {
      if (!s.unlocked) return LOCKED;
      if ((Number(s.stats.gift_ms) || 0) + game.GIFT_COOLDOWN_SECS * 1000 > now) return { fail: { code: 429, error: 'One gift an hour.' } };
      if (amount > Math.floor(s.balance * game.GIFT_MAX_SHARE)) return { fail: { code: 409, error: `You can send at most ${Math.round(game.GIFT_MAX_SHARE * 100)}% of your snow.` } };
      const landed = Math.floor(amount * (1 - game.GIFT_TAX));
      const [r] = await conn.query(
        `UPDATE snow_game g JOIN characters c ON c.id = g.character_id
            SET g.balance = g.balance + ?
          WHERE g.season = ? AND g.character_id = ? AND g.last_golden_at IS NOT NULL AND ${game.activeSql()}`,
        [landed, req.snow.season, to]
      );
      if (!r.affectedRows) return { fail: { code: 404, error: 'They have not found the snow game yet.' } };
      s.balance -= amount;
      s.stats.gift_ms = now;
      game.bump(s, 'gifts');
      s.log('gift', to, amount);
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
           FROM snow_game g JOIN characters c ON c.id = g.character_id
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
         FROM snow_game g JOIN characters c ON c.id = g.character_id
        WHERE g.season = ? AND g.total > 0 AND ${game.activeSql()} AND c.clan IS NOT NULL AND c.clan <> ''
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
        WHERE r.name <> 'Migrated Retainer' AND EXISTS (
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
