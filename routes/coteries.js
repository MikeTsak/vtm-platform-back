// routes/coteries.js
//
// Coterie CRUD, membership, and the coterie XP economy. Extracted out of
// server.fastify.js so it can be mounted in isolation for integration tests
// (see tests/setup/testApp.js) and so the rules engine has one call site.
//
// Authorization model for this chronicle:
//   * read     — any member, or admin. `/all` is a public registry for every
//                logged-in player (names and roster only).
//   * write    — any member may edit their own coterie freely, or admin.
//   * xp award — ADMIN ONLY. Previously any member could POST an arbitrary
//                delta to /xp and mint themselves an unlimited bank.
//   * delete   — admin only.
//
// Every mutation is validated server-side by utils/coterieRules; the client's
// pool arithmetic is treated as a display convenience, never as truth.

const rules = require('../utils/coterieRules');
const { attachFeeding } = require('../services/ghoulFeeding');
const { isAdmin, userOwnsCharacter } = require('../services/guards');
const { parseSheet, retainerDots } = require('../utils/sheet');
const { validateRetainerSheet } = require('../utils/retainerValidation');
const { giftError, checkGhoulGift, splitBlood, withBlood } = require('../utils/ghoulBlood');
const lifecycle = require('../services/coterieLifecycle');
const { withSetOnceDates, notifyNewDates, RETAINER_DATES } = require('../utils/sheetDates');
const { keepTrackers, ghoulTrackers } = require('../services/ghoulTrackers');

const safeParse = (val, fallback) => {
  if (val == null) return fallback;
  if (typeof val !== 'string') return val;
  try {
    const out = JSON.parse(val);
    return out == null ? fallback : out;
  } catch {
    return fallback;
  }
};

// Re-serialises a JSON column for binding back into a statement. mysql2
// returns MariaDB JSON columns already parsed, and binding a JS array as a
// query parameter makes the driver expand it into a comma-separated list
// (an empty array expands to nothing and produces a syntax error), so a
// value read out of a row can never be written straight back in.
const jsonColumn = (val, fallback) => {
  const parsed = safeParse(val, fallback);
  return parsed == null ? null : JSON.stringify(parsed);
};

/* ------------------------------------------------------------------ *
 * Coterie ghouls: blood from more than one member
 * ------------------------------------------------------------------ */

// House rule (2026-10-08): a coterie ghoul is blood bound to its domitor
// only, but may carry one Discipline per Tier. The domitor's Discipline is
// set when the sheet is built; each extra one is 1 dot of a DIFFERENT
// member's highest-rated Discipline, added only by that member (their blood).
// `sheet.bloodSources` maps Discipline -> giving character id.

// Only the display fields the client's power picker produces are kept.
const POWER_FIELDS = ['id', 'name', 'level', 'cost', 'duration', 'dice_pool', 'opposing_pool', 'notes', 'description'];
const cleanPower = (power, discipline) => {
  const out = { discipline };
  for (const k of POWER_FIELDS) {
    if (power && power[k] != null) out[k] = typeof power[k] === 'number' ? power[k] : String(power[k]).slice(0, 2000);
  }
  return out;
};

const disciplineCount = (sheet) =>
  Object.values((sheet && sheet.disciplines) || {}).filter((v) => Number(v) === 1).length;

const CHASSE_MERIT_KEYS = new Set([
  'apartment_towers', 'back_alleys', 'funerary', 'gated_community',
  'hospital', 'nightlife', 'shelter', 'built_in_flock', 'mithraeum'
]);

// Shapes a raw `coteries` row into the object the client consumes, with the
// derived V5 mechanics attached so the sheet does not have to recompute them.
function presentCoterie(row, members = []) {
  if (!row) return null;
  const traits = {
    chasse: rules.chasseForDivision(row.domain_id),
    lien: Number(row.lien) || 0,
    portillon: Number(row.portillon) || 0,
  };
  const backgrounds = safeParse(row.backgrounds_json, []);
  const merits = safeParse(row.merits_json, []).filter((m) => !CHASSE_MERIT_KEYS.has(m && m.key));
  const flaws = safeParse(row.flaws_json, []);

  const budget = rules.computeBudget({
    memberCount: members.length,
    pointsPerMember: Number(row.points_per_member) || 1,
    bonusPoints: Number(row.bonus_points) || 0,
    advancementDots: Number(row.advancement_dots) || 0,
    traits,
    backgrounds,
    merits,
    flaws,
  });

  return {
    id: row.id,
    name: row.name,
    type: row.type,
    concept: row.concept || null,
    domain_id: row.domain_id,
    traits,
    required: safeParse(row.required_json, {}),
    backgrounds,
    merits,
    flaws,
    extras: safeParse(row.extras_json, []),
    points_per_member: Number(row.points_per_member) || 1,
    bonus_points: Number(row.bonus_points) || 0,
    advancement_dots: Number(row.advancement_dots) || 0,
    coterie_xp: Number(row.coterie_xp) || 0,
    rules_override: !!row.rules_override,
    // services/coterieLifecycle.js: 'active' | 'dormant' | 'dissolved'
    status: row.status || 'active',
    dormant_since: row.dormant_since || null,
    dissolve_at: row.dissolve_at || null,
    created_by: row.created_by,
    created_at: row.created_at,
    updated_at: row.updated_at,
    budget,
    mechanics: {
      huntingDifficulty: row.domain_id != null ? rules.divisionDifficulty(row.domain_id) : null,
      chasseSize: rules.CHASSE_SIZE_TABLE[traits.chasse] || null,
      lienBonusDice: rules.lienBonusDice(traits.lien),
      portillonPenaltyDice: rules.portillonPenaltyDice(traits.portillon),
    },
  };
}

module.exports = async function (fastify, opts) {
  const { pool, log, authRequired, requireAdmin, broadcastNtfyAlert } = opts;

  // Cleanup legacy Chasse merits from existing coteries in the database
  (async () => {
    try {
      const [rows] = await pool.query('SELECT id, merits_json FROM coteries WHERE merits_json IS NOT NULL');
      for (const r of rows) {
        const list = safeParse(r.merits_json, []);
        const cleaned = list.filter((m) => !CHASSE_MERIT_KEYS.has(m && m.key));
        if (cleaned.length !== list.length) {
          await pool.query('UPDATE coteries SET merits_json=? WHERE id=?', [
            JSON.stringify(cleaned),
            r.id,
          ]);
          log?.info?.({ coterieId: r.id }, 'Purged legacy Chasse merits from coterie in database');
        }
      }
    } catch (err) {
      // Non-fatal if DB is not ready during isolated test setup
    }
  })();

  /** Resolves the caller's relationship to a coterie. */
  async function access(req, coterieId) {
    if (isAdmin(req.user)) return { allowed: true, admin: true, member: false };
    const [rows] = await pool.query(
      'SELECT 1 FROM coterie_members WHERE coterie_id=? AND user_id=? LIMIT 1',
      [coterieId, req.user.id]
    );
    return { allowed: rows.length > 0, admin: false, member: rows.length > 0 };
  }

  async function loadMembers(conn, coterieId) {
    const [rows] = await (conn || pool).query(
      `SELECT m.user_id, m.character_id, m.display_name,
              COALESCE(ch.name, m.display_name) AS character_name,
              ch.clan
         FROM coterie_members m
         LEFT JOIN characters ch ON ch.id = m.character_id
        WHERE m.coterie_id=?
        ORDER BY m.id ASC`,
      [coterieId]
    );
    return rows;
  }

  // Resolves [{user_id, display_name}] from the client into rows that carry a
  // real character_id, and rejects users who have no character at all — a
  // coterie is a group of characters, not of accounts.
  async function resolveMembers(members, conn) {
    const ids = [...new Set((members || []).map((m) => Number(m.user_id)).filter(Number.isFinite))];
    if (!ids.length) return { rows: [], missing: [] };

    // Pass the caller's conn when it already holds one: awaiting the pool
    // while holding a connection can deadlock under load.
    const [chars] = await (conn || pool).query(
      `SELECT c.id, c.user_id, c.name
         FROM characters c
         JOIN (SELECT user_id, MIN(id) AS id FROM characters WHERE user_id IN (?) GROUP BY user_id) p
           ON p.id = c.id`,
      [ids]
    );
    const byUser = new Map(chars.map((c) => [Number(c.user_id), c]));

    const rows = [];
    const missing = [];
    for (const id of ids) {
      const ch = byUser.get(id);
      if (!ch) { missing.push(id); continue; }
      const supplied = (members || []).find((m) => Number(m.user_id) === id);
      rows.push([id, ch.id, (supplied && supplied.display_name) || ch.name || null]);
    }
    return { rows, missing };
  }

  // Replaces a coterie's roster inside the caller's transaction, logs who left,
  // and wakes a dormant coterie. Shared by PUT (rules + roster in one commit)
  // and /members/set. `rows` come from resolveMembers().
  async function applyRoster(conn, id, rows, before) {
    await conn.query('DELETE FROM coterie_members WHERE coterie_id=?', [id]);
    await conn.query(
      'INSERT INTO coterie_members (coterie_id, user_id, character_id, display_name) VALUES ?',
      [rows.map((r) => [id, r[0], r[1], r[2]])]
    );
    const removed = before.filter((b) => !rows.some((r) => r[0] === b.user_id));
    for (const b of removed) {
      const remName = b.character_name || 'A character';
      await conn.query(
        `INSERT INTO coterie_xp_log
          (coterie_id, user_id, character_id, kind, target_type, target_name, note)
         VALUES (?, ?, ?, 'member_left', 'member', ?, ?)`,
        [id, b.user_id, b.character_id || null, remName, `${remName} left the coterie`]
      );
    }
    // At least MIN_MEMBERS by now: wakes a dormant coterie.
    await lifecycle.syncFloor(conn, id);
    return removed;
  }

  /* ================================================================ *
   * Create
   * ================================================================ */

  fastify.post('/api/coteries', { preHandler: [authRequired] }, async (req, reply) => {
    const body = req.body || {};
    const members = Array.isArray(body.members) ? body.members : [];

    if (!isAdmin(req.user) && !members.some((m) => Number(m.user_id) === Number(req.user.id))) {
      return reply.status(403).send({ error: 'You must include yourself in the coterie' });
    }

    // Only an ST may create a coterie that bypasses the point rules.
    const rulesOverride = isAdmin(req.user) ? !!body.rules_override : false;

    const { rows: memberRows, missing } = await resolveMembers(members);
    if (missing.length) {
      return reply.status(400).send({
        error: 'Every member needs a character sheet before joining a coterie.',
        missing_user_ids: missing,
      });
    }

    const check = rules.validateCoterie({
      name: body.name,
      memberCount: memberRows.length,
      pointsPerMember: body.points_per_member,
      bonusPoints: body.bonus_points,
      domainId: body.domain_id,
      traits: body.traits,
      backgrounds: body.backgrounds,
      merits: body.merits,
      flaws: body.flaws,
      rulesOverride,
    });
    if (check.errors.length) {
      return reply.status(400).send({ error: check.errors[0], errors: check.errors });
    }

    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();

      const bonusPoints = Math.max(0, Math.trunc(Number(body.bonus_points) || 0));
      const bonusCost = bonusPoints * (rules.XP_PER_DOT || 3);
      let creatorChar = null;

      if (bonusCost > 0 && !rulesOverride) {
        const [[ch]] = await conn.query(
          'SELECT id, name, xp FROM characters WHERE user_id=? ORDER BY id ASC LIMIT 1 FOR UPDATE',
          [req.user.id]
        );
        if (!ch) {
          await conn.rollback();
          return reply.status(400).send({ error: 'You need a character sheet to contribute advantage dots to a coterie.' });
        }
        if ((Number(ch.xp) || 0) < bonusCost) {
          await conn.rollback();
          return reply.status(400).send({
            error: `Not enough personal XP to contribute ${bonusPoints} dots (need ${bonusCost}, have ${ch.xp || 0}).`,
          });
        }
        creatorChar = ch;
      }

      const [ins] = await conn.query(
        `INSERT INTO coteries
          (name, type, concept, domain_id, chasse, lien, portillon,
           required_json, backgrounds_json, merits_json, flaws_json, extras_json,
           points_per_member, bonus_points, coterie_xp, rules_override, created_by)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        [
          String(body.name).trim(),
          body.type || null,
          body.concept ? String(body.concept).slice(0, 500) : null,
          body.domain_id ? Number(body.domain_id) : null,
          check.traits.chasse, check.traits.lien, check.traits.portillon,
          body.required ? JSON.stringify(body.required) : null,
          JSON.stringify(check.backgrounds),
          JSON.stringify(check.merits),
          JSON.stringify(check.flaws),
          JSON.stringify(Array.isArray(body.extras) ? body.extras : []),
          check.pointsPerMember,
          bonusPoints,
          // Starting XP is an ST award, not something a player declares.
          isAdmin(req.user) ? Math.max(0, Number(body.coterie_xp) || 0) : 0,
          rulesOverride ? 1 : 0,
          req.user.id,
        ]
      );
      const coterieId = ins.insertId;

      await conn.query(
        'INSERT INTO coterie_members (coterie_id, user_id, character_id, display_name) VALUES ?',
        [memberRows.map((r) => [coterieId, r[0], r[1], r[2]])]
      );

      if (creatorChar && bonusCost > 0) {
        await conn.query('UPDATE characters SET xp = xp - ? WHERE id=?', [bonusCost, creatorChar.id]);
        await conn.query(
          `INSERT INTO xp_log (character_id, action, target, from_level, to_level, cost, payload, actor_id)
           VALUES (?,?,?,?,?,?,?,?)`,
          [
            creatorChar.id, 'coterie_bonus_points',
            `Coterie creation: ${String(body.name).trim()}`,
            null, null, bonusCost,
            JSON.stringify({ coterie_id: coterieId, bonus_points: bonusPoints }),
            req.user.id,
          ]
        ).catch(() => {});
        await conn.query(
          `INSERT INTO coterie_xp_log
            (coterie_id, user_id, kind, bank_delta, personal_delta, character_id,
             target_type, target_key, target_name, from_dots, to_dots, note)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
          [
            coterieId, req.user.id, 'spend', 0, -bonusCost, creatorChar.id,
            'bonus_points', 'creation_bonus', 'Contributed Advantage dots', 0, bonusPoints,
            `Contributed ${bonusPoints} dot(s) (${bonusCost} XP) at creation by ${creatorChar.name || 'creator'}`.slice(0, 500),
          ]
        );
      }

      const startingXp = isAdmin(req.user) ? Math.max(0, Number(body.coterie_xp) || 0) : 0;
      if (startingXp > 0) {
        await conn.query(
          `INSERT INTO coterie_xp_log (coterie_id, user_id, kind, bank_delta, note)
           VALUES (?,?,?,?,?)`,
          [coterieId, req.user.id, 'award', startingXp, 'Starting coterie XP']
        );
      }

      await conn.commit();

      const [[row]] = await conn.query('SELECT * FROM coteries WHERE id=?', [coterieId]);
      const memberList = await loadMembers(conn, coterieId);
      log.ok('Coterie created', { id: coterieId, by_user_id: req.user.id });
      if (typeof broadcastNtfyAlert === 'function') {
        broadcastNtfyAlert(`A new Coterie **"${row.name}"** was just formed!`, {
          title: 'New Coterie', tags: 'shield', priority: 'default',
        });
      }
      reply.status(201).send({
        coterie: presentCoterie(row, memberList),
        members: memberList,
        warnings: check.warnings,
      });
    } catch (e) {
      await conn.rollback();
      log.err('Create coterie failed', { message: e.message, stack: e.stack });
      reply.status(500).send({ error: 'Failed to create coterie' });
    } finally {
      conn.release();
    }
  });

  /* ================================================================ *
   * Read
   * ================================================================ */

  // Public registry — every logged-in player sees who is out there.
  // GROUP_CONCAT is capped at 1024 bytes by default, which silently truncated
  // large rosters; members are fetched as rows and grouped in JS instead.
  fastify.get('/api/coteries/all', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      const [rows] = await pool.query(`
        SELECT c.id, c.name, c.type, c.concept, c.domain_id,
               c.chasse, c.lien, c.portillon, c.status, c.dissolve_at
          FROM coteries c
         WHERE c.status <> 'dissolved'
         ORDER BY c.name ASC
      `);
      if (!rows.length) return reply.send({ coteries: [] });

      const [memberRows] = await pool.query(
        `SELECT m.coterie_id, COALESCE(ch.name, m.display_name) AS character_name, ch.clan
           FROM coterie_members m
           LEFT JOIN characters ch ON ch.id = m.character_id
          WHERE m.coterie_id IN (?)`,
        [rows.map((r) => r.id)]
      );
      const byCoterie = new Map();
      for (const m of memberRows) {
        if (!byCoterie.has(m.coterie_id)) byCoterie.set(m.coterie_id, []);
        byCoterie.get(m.coterie_id).push({ name: m.character_name, clan: m.clan || null });
      }

      reply.send({
        coteries: rows.map((r) => {
          const roster = byCoterie.get(r.id) || [];
          return {
            ...r,
            chasse: rules.chasseForDivision(r.domain_id),
            member_count: roster.length,
            members: roster,
            mechanics: {
              huntingDifficulty: r.domain_id != null ? rules.divisionDifficulty(r.domain_id) : null,
              lienBonusDice: rules.lienBonusDice(r.lien),
              portillonPenaltyDice: rules.portillonPenaltyDice(r.portillon),
            },
          };
        }),
      });
    } catch (e) {
      log.err('Load public coteries failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to load public coteries' });
    }
  });

  // List coteries the caller can actually edit (admin → all).
  fastify.get('/api/coteries', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      const [rows] = isAdmin(req.user)
        ? await pool.query('SELECT * FROM coteries ORDER BY updated_at DESC')
        : await pool.query(
            `SELECT c.* FROM coteries c
               JOIN coterie_members m ON m.coterie_id=c.id
              WHERE m.user_id=?
              ORDER BY c.updated_at DESC`,
            [req.user.id]
          );
      if (!rows.length) return reply.send({ coteries: [] });

      const [memberRows] = await pool.query(
        `SELECT m.coterie_id, m.user_id, m.character_id, m.display_name,
                COALESCE(ch.name, m.display_name) AS character_name, ch.clan
           FROM coterie_members m
           LEFT JOIN characters ch ON ch.id = m.character_id
          WHERE m.coterie_id IN (?)`,
        [rows.map((r) => r.id)]
      );
      const byCoterie = new Map();
      for (const m of memberRows) {
        if (!byCoterie.has(m.coterie_id)) byCoterie.set(m.coterie_id, []);
        byCoterie.get(m.coterie_id).push(m);
      }

      const coterieIds = rows.map((r) => r.id);
      const [eventRows] = await pool.query(
        `SELECT id, coterie_id, user_id, kind, character_id, target_name, note, created_at
           FROM coterie_xp_log
          WHERE coterie_id IN (?)
          ORDER BY created_at DESC, id DESC`,
        [coterieIds]
      );
      const eventsByCoterie = new Map();
      for (const ev of eventRows) {
        if (!eventsByCoterie.has(ev.coterie_id)) eventsByCoterie.set(ev.coterie_id, []);
        if (eventsByCoterie.get(ev.coterie_id).length < 5) {
          eventsByCoterie.get(ev.coterie_id).push(ev);
        }
      }

      reply.send({
        coteries: rows.map((r) => {
          const mem = byCoterie.get(r.id) || [];
          const evs = eventsByCoterie.get(r.id) || [];
          return { ...presentCoterie(r, mem), members: mem, events: evs };
        }),
      });
    } catch (e) {
      log.err('List coteries failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to load coteries' });
    }
  });

  fastify.get('/api/coteries/:id', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      const id = Number(req.params.id);
      const [[row]] = await pool.query('SELECT * FROM coteries WHERE id=?', [id]);
      if (!row) return reply.status(404).send({ error: 'Not found' });

      const { allowed } = await access(req, id);
      if (!allowed) return reply.status(403).send({ error: 'Not allowed' });

      const members = await loadMembers(null, id);
      const [xpLog] = await pool.query(
        `SELECT id, user_id, kind, bank_delta, personal_delta, target_type,
                target_key, target_name, from_dots, to_dots, note, created_at
           FROM coterie_xp_log WHERE coterie_id=? ORDER BY created_at DESC, id DESC LIMIT 100`,
        [id]
      );

      const [retainers] = await pool.query(
        'SELECT id, name, tier, domitor_character_id FROM retainers WHERE coterie_id=? ORDER BY tier DESC, name',
        [id]
      );
      await attachFeeding(pool, retainers, (r) => !!r.domitor_character_id);

      reply.send({
        coterie: presentCoterie(row, members),
        members,
        xp_log: xpLog,
        events: xpLog.filter((x) => ['member_left', 'status', 'revoked'].includes(x.kind)),
        retainers,
      });
    } catch (e) {
      log.err('Read coterie failed', { message: e.message, stack: e.stack });
      reply.status(500).send({ error: 'Failed to load coterie' });
    }
  });

  /* ================================================================ *
   * Update
   * ================================================================ */

  fastify.put('/api/coteries/:id', { preHandler: [authRequired] }, async (req, reply) => {
    const id = Number(req.params.id);
    const { allowed, admin } = await access(req, id);
    if (!allowed) return reply.status(403).send({ error: 'Not allowed' });

    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();

      const [[existing]] = await conn.query('SELECT * FROM coteries WHERE id=? FOR UPDATE', [id]);
      if (!existing) {
        await conn.rollback();
        return reply.status(404).send({ error: 'Not found' });
      }

      const body = req.body || {};
      const members = await loadMembers(conn, id);

      // The builder saves roster + rules together (PUT, then /members/set), so
      // the rules must be judged against the roster being submitted, not the
      // stored one — otherwise adding the 3rd member fails "currently 2".
      let memberCount = members.length;
      let newRoster = null;
      if (Array.isArray(body.members)) {
        if (!admin && !body.members.some((m) => Number(m.user_id) === Number(req.user.id))) {
          await conn.rollback();
          return reply.status(403).send({ error: 'You must include yourself in the coterie' });
        }
        const { rows, missing } = await resolveMembers(body.members, conn);
        if (missing.length) {
          await conn.rollback();
          return reply.status(400).send({
            error: 'Every member needs a character sheet before joining a coterie.',
            missing_user_ids: missing,
          });
        }
        newRoster = rows;
        memberCount = rows.length;
      }

      // Only an ST may flip the override; members inherit whatever is set.
      const rulesOverride = admin && body.rules_override !== undefined
        ? !!body.rules_override
        : !!existing.rules_override;

      const existingBonus = Math.max(0, Math.trunc(Number(existing.bonus_points) || 0));
      const requestedBonus = body.bonus_points !== undefined
        ? Math.max(0, Math.trunc(Number(body.bonus_points) || 0))
        : existingBonus;
      const deltaBonus = requestedBonus - existingBonus;
      const deltaCost = deltaBonus * (rules.XP_PER_DOT || 3);

      if (deltaBonus < 0 && !rulesOverride) {
        await conn.rollback();
        return reply.status(400).send({ error: 'Contributed advantage dots cannot be reduced without Storyteller override.' });
      }

      let editorChar = null;
      if (deltaBonus > 0 && !rulesOverride) {
        const [[ch]] = await conn.query(
          'SELECT id, name, xp FROM characters WHERE user_id=? ORDER BY id ASC LIMIT 1 FOR UPDATE',
          [req.user.id]
        );
        if (!ch) {
          await conn.rollback();
          return reply.status(400).send({ error: 'You need a character sheet to contribute advantage dots to a coterie.' });
        }
        if ((Number(ch.xp) || 0) < deltaCost) {
          await conn.rollback();
          return reply.status(400).send({
            error: `Not enough personal XP to contribute ${deltaBonus} more dots (need ${deltaCost}, have ${ch.xp || 0}).`,
          });
        }
        editorChar = ch;
      }

      const merged = {
        name: body.name !== undefined ? body.name : existing.name,
        memberCount,
        pointsPerMember: body.points_per_member !== undefined
          ? body.points_per_member : existing.points_per_member,
        bonusPoints: requestedBonus,
        // Server-owned: only /purchase and /contribute move it.
        advancementDots: existing.advancement_dots,
        domainId: body.domain_id !== undefined ? body.domain_id : existing.domain_id,
        traits: body.traits !== undefined ? body.traits : {
          chasse: existing.chasse, lien: existing.lien, portillon: existing.portillon,
        },
        backgrounds: body.backgrounds !== undefined
          ? body.backgrounds : safeParse(existing.backgrounds_json, []),
        merits: body.merits !== undefined
          ? body.merits : safeParse(existing.merits_json, []),
        flaws: body.flaws !== undefined
          ? body.flaws : safeParse(existing.flaws_json, []),
        rulesOverride,
      };

      const check = rules.validateCoterie(merged);
      if (check.errors.length) {
        await conn.rollback();
        return reply.status(400).send({ error: check.errors[0], errors: check.errors });
      }

      const fields = [
        'name=?', 'type=?', 'concept=?', 'domain_id=?',
        'chasse=?', 'lien=?', 'portillon=?',
        'required_json=?', 'backgrounds_json=?', 'merits_json=?', 'flaws_json=?', 'extras_json=?',
        'points_per_member=?', 'bonus_points=?', 'rules_override=?',
      ];
      const params = [
        String(merged.name).trim(),
        body.type !== undefined ? (body.type || null) : existing.type,
        body.concept !== undefined
          ? (body.concept ? String(body.concept).slice(0, 500) : null)
          : existing.concept,
        merged.domainId ? Number(merged.domainId) : null,
        check.traits.chasse, check.traits.lien, check.traits.portillon,
        // Carried-over JSON columns are re-stringified rather than passed
        // through. mysql2 hands MariaDB JSON columns back already parsed, and
        // binding a JS array as a parameter makes the driver expand it into a
        // comma-separated list — an empty one expands to nothing and breaks
        // the statement.
        body.required !== undefined
          ? (body.required ? JSON.stringify(body.required) : null)
          : jsonColumn(existing.required_json, null),
        JSON.stringify(check.backgrounds),
        JSON.stringify(check.merits),
        JSON.stringify(check.flaws),
        body.extras !== undefined
          ? JSON.stringify(Array.isArray(body.extras) ? body.extras : [])
          : jsonColumn(existing.extras_json, []),
        check.pointsPerMember,
        Number(merged.bonusPoints) || 0,
        rulesOverride ? 1 : 0,
      ];

      // coterie_xp is never writable here — it moves only through /xp
      // (ST award) and /purchase (member spend), both of which write a ledger
      // row. Letting PUT set it was how members minted unlimited XP.
      if (admin && body.coterie_xp !== undefined
          && Number(body.coterie_xp) !== Number(existing.coterie_xp)) {
        const target = Math.max(0, Number(body.coterie_xp) || 0);
        const delta = target - Number(existing.coterie_xp || 0);
        fields.push('coterie_xp=?');
        params.push(target);
        await conn.query(
          `INSERT INTO coterie_xp_log (coterie_id, user_id, kind, bank_delta, note)
           VALUES (?,?,?,?,?)`,
          [id, req.user.id, 'adjust', delta, 'Set directly by Storyteller']
        );
      }

      await conn.query(`UPDATE coteries SET ${fields.join(', ')} WHERE id=?`, [...params, id]);

      if (editorChar && deltaCost > 0) {
        await conn.query('UPDATE characters SET xp = xp - ? WHERE id=?', [deltaCost, editorChar.id]);
        await conn.query(
          `INSERT INTO xp_log (character_id, action, target, from_level, to_level, cost, payload, actor_id)
           VALUES (?,?,?,?,?,?,?,?)`,
          [
            editorChar.id, 'coterie_bonus_points',
            `Coterie update: ${merged.name}`,
            null, null, deltaCost,
            JSON.stringify({ coterie_id: id, bonus_points: requestedBonus, delta: deltaBonus }),
            req.user.id,
          ]
        ).catch(() => {});
        await conn.query(
          `INSERT INTO coterie_xp_log
            (coterie_id, user_id, kind, bank_delta, personal_delta, character_id,
             target_type, target_key, target_name, from_dots, to_dots, note)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
          [
            id, req.user.id, 'spend', 0, -deltaCost, editorChar.id,
            'bonus_points', 'update_bonus', 'Contributed Advantage dots', existingBonus, requestedBonus,
            `Contributed ${deltaBonus} dot(s) (${deltaCost} XP) by ${editorChar.name || 'member'}`.slice(0, 500),
          ]
        );
      }

      // Rules and roster commit together: a failed save can never leave the
      // stored roster out of step with what the builder showed.
      const removedMembers = newRoster ? await applyRoster(conn, id, newRoster, members) : [];

      await conn.commit();

      if (removedMembers.length) {
        log.adm('Coterie members removed', {
          coterie_id: id, by_user_id: req.user.id,
          removed: removedMembers.map((b) => b.character_name || b.user_id),
        });
      }

      const [[row]] = await conn.query('SELECT * FROM coteries WHERE id=?', [id]);
      const finalMembers = newRoster ? await loadMembers(conn, id) : members;
      reply.send({
        coterie: presentCoterie(row, finalMembers),
        members: finalMembers,
        warnings: check.warnings,
      });
    } catch (e) {
      await conn.rollback().catch(() => {});
      log.err('Update coterie failed', { message: e.message, stack: e.stack });
      reply.status(500).send({ error: 'Failed to update coterie' });
    } finally {
      conn.release();
    }
  });

  /* ================================================================ *
   * Membership
   * ================================================================ */

  fastify.post('/api/coteries/:id/members/set', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      const id = Number(req.params.id);
      const { allowed, admin } = await access(req, id);
      if (!allowed) return reply.status(403).send({ error: 'Not allowed' });

      const members = Array.isArray((req.body || {}).members) ? req.body.members : [];
      if (!admin && !members.some((m) => Number(m.user_id) === Number(req.user.id))) {
        return reply.status(403).send({ error: 'You must include yourself in the coterie' });
      }

      const { rows, missing } = await resolveMembers(members);
      if (missing.length) {
        return reply.status(400).send({
          error: 'Every member needs a character sheet before joining a coterie.',
          missing_user_ids: missing,
        });
      }
      if (rows.length < rules.MIN_MEMBERS) {
        return reply.status(400).send({ error: `At least ${rules.MIN_MEMBERS} members are required` });
      }

      const before = await loadMembers(null, id);

      let removedMembers;
      const conn = await pool.getConnection();
      try {
        await conn.beginTransaction();
        removedMembers = await applyRoster(conn, id, rows, before);
        await conn.commit();
      } catch (e) {
        await conn.rollback();
        throw e;
      } finally {
        conn.release();
      }

      // Membership changes shift the coterie pool, so they are worth a trace
      // even though any member is allowed to make them.
      const removed = removedMembers.map((b) => b.character_name || b.user_id);
      if (removed.length) {
        log.adm('Coterie members removed', {
          coterie_id: id, by_user_id: req.user.id, removed,
        });
      }

      const after = await loadMembers(null, id);
      reply.send({ members: after });
    } catch (e) {
      log.err('Set coterie members failed', { message: e.message, stack: e.stack });
      reply.status(500).send({ error: 'Failed to set members' });
    }
  });

  /* ================================================================ *
   * Membership — leave coterie
   * ================================================================ */

  fastify.post('/api/coteries/:id/leave', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      const id = Number(req.params.id);
      const [members] = await pool.query(
        `SELECT m.id, m.character_id, m.display_name,
                COALESCE(ch.name, m.display_name) AS character_name
           FROM coterie_members m
           LEFT JOIN characters ch ON ch.id = m.character_id
          WHERE m.coterie_id=? AND m.user_id=?`,
        [id, req.user.id]
      );
      if (!members.length) {
        return reply.status(400).send({ error: 'You are not a member of this coterie' });
      }

      const [[coterie]] = await pool.query('SELECT id, name FROM coteries WHERE id=?', [id]);
      if (!coterie) {
        return reply.status(404).send({ error: 'Coterie not found' });
      }

      let charName = members[0].character_name;
      let charId = members[0].character_id;
      if (!charName || charName.startsWith('User #')) {
        const [[fallbackChar]] = await pool.query(
          'SELECT id, name FROM characters WHERE user_id=? ORDER BY id ASC LIMIT 1',
          [req.user.id]
        );
        if (fallbackChar) {
          charName = fallbackChar.name;
          charId = charId || fallbackChar.id;
        }
      }
      if (!charName) charName = 'A character';

      const conn = await pool.getConnection();
      try {
        await conn.beginTransaction();
        await conn.query('DELETE FROM coterie_members WHERE coterie_id=? AND user_id=?', [id, req.user.id]);

        const [[remaining]] = await conn.query(
          'SELECT COUNT(*) AS count FROM coterie_members WHERE coterie_id=?',
          [id]
        );

        let deleted = false;
        let notice = null;
        if (Number(remaining?.count || 0) === 0) {
          await conn.query('DELETE FROM coteries WHERE id=?', [id]);
          deleted = true;
          log.adm('Coterie deleted because last member left', { coterie_id: id, by_user_id: req.user.id });
        } else {
          await conn.query(
            `INSERT INTO coterie_xp_log
              (coterie_id, user_id, character_id, kind, target_type, target_name, note)
             VALUES (?, ?, ?, 'member_left', 'member', ?, ?)`,
            [id, req.user.id, charId || null, charName, `${charName} left the coterie`]
          );

          log.adm('Member left coterie', {
            coterie_id: id,
            user_id: req.user.id,
            character_id: charId,
            character_name: charName,
            remaining_members: remaining.count,
          });
          // Below the floor now: the coterie goes dormant.
          notice = await lifecycle.syncFloor(conn, id);
        }

        await conn.commit();
        lifecycle.announce([notice]);
        reply.send({ ok: true, deleted, coterie_id: id, character_name: charName });
      } catch (e) {
        await conn.rollback();
        throw e;
      } finally {
        conn.release();
      }
    } catch (e) {
      log.err('Leave coterie failed', { message: e.message, stack: e.stack });
      reply.status(500).send({ error: 'Failed to leave coterie' });
    }
  });

  /* ================================================================ *
   * XP — award (ST only)
   * ================================================================ */

  fastify.post('/api/coteries/:id/xp', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const id = Number(req.params.id);
      const delta = Math.trunc(Number((req.body || {}).delta) || 0);
      if (!delta) return reply.status(400).send({ error: 'delta must be a non-zero integer' });

      const [[row]] = await pool.query('SELECT coterie_xp FROM coteries WHERE id=?', [id]);
      if (!row) return reply.status(404).send({ error: 'Not found' });

      const before = Number(row.coterie_xp) || 0;
      const after = Math.max(0, before + delta);
      const applied = after - before;

      await pool.query('UPDATE coteries SET coterie_xp=? WHERE id=?', [after, id]);
      await pool.query(
        `INSERT INTO coterie_xp_log (coterie_id, user_id, kind, bank_delta, note)
         VALUES (?,?,?,?,?)`,
        [id, req.user.id, applied >= 0 ? 'award' : 'adjust', applied,
         ((req.body || {}).note || '').slice(0, 500) || null]
      );

      log.xp('Coterie XP award', { coterie_id: id, by_user_id: req.user.id, delta: applied });
      reply.send({ coterie_xp: after });
    } catch (e) {
      log.err('Adjust coterie XP failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to adjust XP' });
    }
  });

  /* ================================================================ *
   * XP — purchase (members, hybrid bank + personal top-up)
   * ================================================================ */

  /**
   * Raise a Domain trait, Background or Merit after character creation.
   *
   * body: {
   *   target: { kind: 'domain'|'background'|'merit', key: string },
   *   to_dots: number,
   *   from_bank: number,        // XP drawn from the coterie bank
   *   from_personal: number,    // XP drawn from the caller's own character
   *   note?: string
   * }
   *
   * Cost is the V5 Advantage rate: 3 XP per new dot. The two funding sources
   * must add up to exactly the cost — the client proposes the split, the
   * server verifies both sides can cover it and moves them atomically.
   */
  fastify.post('/api/coteries/:id/purchase', { preHandler: [authRequired] }, async (req, reply) => {
    const id = Number(req.params.id);
    const body = req.body || {};
    const target = body.target || {};
    const kind = String(target.kind || '');
    const key = String(target.key || '').trim().toLowerCase();
    const toDots = Math.trunc(Number(body.to_dots));

    const { allowed } = await access(req, id);
    if (!allowed) return reply.status(403).send({ error: 'Not allowed' });

    if (!['domain', 'background', 'merit'].includes(kind)) {
      return reply.status(400).send({ error: 'target.kind must be domain, background or merit' });
    }
    if (!Number.isFinite(toDots) || toDots < 0 || toDots > rules.MAX_DOTS) {
      return reply.status(400).send({ error: `to_dots must be between 0 and ${rules.MAX_DOTS}` });
    }

    const catalog = kind === 'domain' ? null
      : kind === 'background' ? rules.COTERIE_BACKGROUNDS
      : rules.COTERIE_MERITS;
    if (kind === 'domain' && key === 'chasse') {
      return reply.status(400).send({ error: 'Chasse is determined by the domain and cannot be purchased with XP' });
    }
    if (kind === 'domain' && !rules.DOMAIN_TRAITS.includes(key)) {
      return reply.status(400).send({ error: 'Unknown domain trait' });
    }
    if (kind === 'merit' && CHASSE_MERIT_KEYS.has(key)) {
      return reply.status(400).send({ error: 'Chasse merits are fixed features of the domain and cannot be purchased' });
    }
    if (catalog && !catalog[key]) {
      return reply.status(400).send({ error: `Unknown coterie ${kind}: ${key}` });
    }
    if (kind === 'background' && catalog[key].flaw) {
      return reply.status(400).send({ error: `${catalog[key].name} is a Flaw: it grants dots, it is not bought with XP` });
    }

    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();

      const [[row]] = await conn.query('SELECT * FROM coteries WHERE id=? FOR UPDATE', [id]);
      if (!row) { await conn.rollback(); return reply.status(404).send({ error: 'Not found' }); }

      const traits = {
        chasse: Number(row.chasse) || 0,
        lien: Number(row.lien) || 0,
        portillon: Number(row.portillon) || 0,
      };
      const backgrounds = safeParse(row.backgrounds_json, []);
      const merits = safeParse(row.merits_json, []);
      const flaws = safeParse(row.flaws_json, []);

      const list = kind === 'background' ? backgrounds : merits;
      const existingEntry = kind === 'domain' ? null : list.find((x) => x.key === key);
      const fromDots = kind === 'domain' ? traits[key] : (existingEntry ? Number(existingEntry.dots) || 0 : 0);

      if (toDots <= fromDots) {
        await conn.rollback();
        return reply.status(400).send({
          error: 'XP buys new dots only. Drop a rating with the builder instead — V5 gives no refund.',
        });
      }

      const cost = rules.xpForDots(fromDots, toDots);

      const fromBank = Math.max(0, Math.trunc(Number(body.from_bank) || 0));
      const fromPersonal = Math.max(0, Math.trunc(Number(body.from_personal) || 0));
      if (fromBank + fromPersonal !== cost) {
        await conn.rollback();
        return reply.status(400).send({
          error: `Funding must total the cost of ${cost} XP (got ${fromBank + fromPersonal}).`,
          cost,
        });
      }

      const bank = Number(row.coterie_xp) || 0;
      if (fromBank > bank) {
        await conn.rollback();
        return reply.status(400).send({
          error: `The coterie bank holds ${bank} XP, cannot draw ${fromBank}.`, cost,
        });
      }

      // Personal top-up comes out of the caller's own character sheet.
      let character = null;
      if (fromPersonal > 0) {
        const [[ch]] = await conn.query(
          'SELECT id, name, xp FROM characters WHERE user_id=? ORDER BY id ASC LIMIT 1 FOR UPDATE',
          [req.user.id]
        );
        if (!ch) {
          await conn.rollback();
          return reply.status(400).send({ error: 'You need a character sheet to contribute personal XP.' });
        }
        if ((Number(ch.xp) || 0) < fromPersonal) {
          await conn.rollback();
          return reply.status(400).send({
            error: `Not enough personal XP (need ${fromPersonal}, have ${ch.xp || 0}).`, cost,
          });
        }
        character = ch;
      }

      // Apply the dot change, then re-validate the whole coterie so a purchase
      // can never push it into an illegal state (e.g. a Domain Merit bought
      // for a trait the coterie no longer holds).
      if (kind === 'domain') {
        traits[key] = toDots;
      } else if (existingEntry) {
        existingEntry.dots = toDots;
        existingEntry.name = catalog[key].name;
      } else {
        list.push({ key, name: catalog[key].name, dots: toDots, note: null });
      }

      const members = await loadMembers(conn, id);
      const check = rules.validateCoterie({
        name: row.name,
        memberCount: members.length,
        pointsPerMember: row.points_per_member,
        bonusPoints: row.bonus_points,
        advancementDots: (Number(row.advancement_dots) || 0) + (toDots - fromDots),
        domainId: row.domain_id,
        traits,
        backgrounds,
        merits,
        flaws,
        // XP purchases legitimately exceed the creation pool — that is the
        // point of advancement — so only the structural rules apply here.
        rulesOverride: true,
      });
      if (check.errors.length) {
        await conn.rollback();
        return reply.status(400).send({ error: check.errors[0], errors: check.errors });
      }

      await conn.query(
        `UPDATE coteries
            SET chasse=?, lien=?, portillon=?, backgrounds_json=?, merits_json=?, coterie_xp=?,
                advancement_dots = advancement_dots + ?
          WHERE id=?`,
        [
          check.traits.chasse, check.traits.lien, check.traits.portillon,
          JSON.stringify(check.backgrounds), JSON.stringify(check.merits),
          bank - fromBank, toDots - fromDots, id,
        ]
      );

      if (fromPersonal > 0 && character) {
        await conn.query('UPDATE characters SET xp = xp - ? WHERE id=?', [fromPersonal, character.id]);
        await conn.query(
          `INSERT INTO xp_log (character_id, action, target, from_level, to_level, cost, payload)
           VALUES (?,?,?,?,?,?,?)`,
          [
            character.id, 'coterie_advantage',
            `${row.name}: ${kind === 'domain' ? key : catalog[key].name}`,
            fromDots, toDots, fromPersonal,
            JSON.stringify({ coterie_id: id, kind, key, from_bank: fromBank }),
          ]
        ).catch(() => { /* xp_log is best-effort, as elsewhere */ });
      }

      const targetName = kind === 'domain'
        ? key.charAt(0).toUpperCase() + key.slice(1)
        : catalog[key].name;

      await conn.query(
        `INSERT INTO coterie_xp_log
          (coterie_id, user_id, kind, bank_delta, personal_delta, character_id,
           target_type, target_key, target_name, from_dots, to_dots, note)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
        [
          id, req.user.id, 'spend', -fromBank, -fromPersonal,
          character ? character.id : null,
          kind, key, targetName, fromDots, toDots,
          (body.note || '').slice(0, 500) || null,
        ]
      );

      await conn.commit();

      const [[updated]] = await conn.query('SELECT * FROM coteries WHERE id=?', [id]);
      log.xp('Coterie purchase', {
        coterie_id: id, by_user_id: req.user.id, kind, key,
        from: fromDots, to: toDots, cost, from_bank: fromBank, from_personal: fromPersonal,
      });
      reply.send({
        coterie: presentCoterie(updated, members),
        members,
        spent: { cost, from_bank: fromBank, from_personal: fromPersonal },
        remaining_personal_xp: character ? (Number(character.xp) - fromPersonal) : null,
        warnings: check.warnings,
      });
    } catch (e) {
      await conn.rollback();
      log.err('Coterie purchase failed', { message: e.message, stack: e.stack });
      reply.status(500).send({ error: 'Failed to complete the purchase' });
    } finally {
      conn.release();
    }
  });

  /* ================================================================ *
   * XP — deposit (member moves personal XP into the bank)
   * ================================================================ */

  // One-way: a deposit is never refunded. A withdrawal would let XP move
  // between characters through the bank.
  fastify.post('/api/coteries/:id/deposit', { preHandler: [authRequired] }, async (req, reply) => {
    const id = Number(req.params.id);
    const amount = Number((req.body || {}).amount);
    if (!Number.isInteger(amount) || amount < 1) {
      return reply.status(400).send({ error: 'amount must be a positive whole number of XP' });
    }

    const { member } = await access(req, id);
    if (!member) return reply.status(403).send({ error: 'Only a member can deposit into this coterie' });

    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      const [[ch]] = await conn.query(
        'SELECT id, name, xp FROM characters WHERE user_id=? ORDER BY id ASC LIMIT 1 FOR UPDATE',
        [req.user.id]
      );
      if (!ch) {
        await conn.rollback();
        return reply.status(400).send({ error: 'You need a character sheet to deposit XP.' });
      }
      if ((Number(ch.xp) || 0) < amount) {
        await conn.rollback();
        return reply.status(400).send({ error: `Not enough personal XP (need ${amount}, have ${ch.xp || 0}).` });
      }
      const [[row]] = await conn.query('SELECT name, coterie_xp FROM coteries WHERE id=? FOR UPDATE', [id]);
      if (!row) { await conn.rollback(); return reply.status(404).send({ error: 'Not found' }); }

      await conn.query('UPDATE characters SET xp = xp - ? WHERE id=?', [amount, ch.id]);
      await conn.query('UPDATE coteries SET coterie_xp = coterie_xp + ? WHERE id=?', [amount, id]);
      await conn.query(
        `INSERT INTO xp_log (character_id, action, target, from_level, to_level, cost, payload, actor_id)
         VALUES (?,?,?,?,?,?,?,?)`,
        [ch.id, 'coterie_deposit', `Deposit to ${row.name}`, null, null, amount,
         JSON.stringify({ coterie_id: id }), req.user.id]
      ).catch(() => { /* xp_log is best-effort, as elsewhere */ });
      await conn.query(
        `INSERT INTO coterie_xp_log (coterie_id, user_id, kind, bank_delta, personal_delta, character_id, note)
         VALUES (?,?,?,?,?,?,?)`,
        [id, req.user.id, 'deposit', amount, -amount, ch.id, `Deposited by ${ch.name || 'a member'}`.slice(0, 500)]
      );
      await conn.commit();

      log.xp('Coterie XP deposit', { coterie_id: id, by_user_id: req.user.id, character_id: ch.id, amount });
      reply.send({ coterie_xp: (Number(row.coterie_xp) || 0) + amount, remaining_personal_xp: Number(ch.xp) - amount });
    } catch (e) {
      await conn.rollback();
      log.err('Coterie deposit failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to deposit XP' });
    } finally {
      conn.release();
    }
  });

  /* ================================================================ *
   * Contribute — hand a personal Background over to the coterie
   * ================================================================ */

  /**
   * Moves one Background off the caller's own character sheet and into the
   * coterie's shared Backgrounds, free of XP (the dots were already paid for).
   * Only entries listed in rules.CONTRIBUTABLE_BACKGROUNDS are eligible. The
   * contributed dots add to the coterie's rating (corebook p.195: Advantage
   * dots go into the pool); a contribution that would pass the Background's
   * maximum is refused rather than silently losing the excess.
   *
   * Retainers dots that hold up the caller's own retainers can't be given away
   * and used again: those retainers move into the coterie with them, once the
   * caller agrees (bring_retainers), or the contribution is refused.
   *
   * A background held several times (three Havens) is told apart by `instance`;
   * without it the first one goes.
   *
   * body: { character_entry_id: string, instance?: number, bring_retainers?: boolean }
   */
  fastify.post('/api/coteries/:id/contribute', { preHandler: [authRequired] }, async (req, reply) => {
    const id = Number(req.params.id);
    const entryId = String((req.body || {}).character_entry_id || '');
    const instance = (req.body || {}).instance;

    const { member } = await access(req, id);
    if (!member) return reply.status(403).send({ error: 'Only a member can contribute to this coterie' });

    const key = rules.CONTRIBUTABLE_BACKGROUNDS[entryId];
    if (!key) return reply.status(400).send({ error: 'That merit has no coterie-shared equivalent.' });
    const def = rules.COTERIE_BACKGROUNDS[key];

    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();

      const [[ch]] = await conn.query(
        'SELECT id, name, sheet FROM characters WHERE user_id=? ORDER BY id ASC LIMIT 1 FOR UPDATE',
        [req.user.id]
      );
      if (!ch) {
        await conn.rollback();
        return reply.status(400).send({ error: 'You need a character sheet to contribute.' });
      }

      const sheet = parseSheet(ch.sheet);
      const holders = [sheet.backgrounds, sheet.advantages && sheet.advantages.merits]
        .filter(Array.isArray);
      let arr = null;
      let idx = -1;
      for (const a of holders) {
        idx = a.findIndex((e) => e && e.id === entryId && Number(e.dots) > 0
          && (instance === undefined || (Number(e.instance) || 0) === Number(instance)));
        if (idx !== -1) { arr = a; break; }
      }
      if (!arr) {
        await conn.rollback();
        return reply.status(400).send({ error: `Your character has no ${def.name} to contribute.` });
      }
      const [entry] = arr.splice(idx, 1);
      const givenDots = Number(entry.dots) || 0;

      const moving = [];
      if (key === 'retainers') {
        const [own] = await conn.query(
          'SELECT id, name, tier, sheet FROM retainers WHERE character_id=? ORDER BY tier DESC, id FOR UPDATE', [ch.id]
        );
        const used = own.reduce((sum, r) => sum + Number(r.tier), 0);
        // Tiers the given dots were covering (sheet no longer holds them here).
        let inUse = Math.min(givenDots, Math.max(0, used - retainerDots(sheet)));
        if (inUse > 0) {
          const total = inUse;
          for (const r of own) {
            if (Number(r.tier) <= inUse) { moving.push(r); inUse -= Number(r.tier); }
          }
          const canBring = inUse === 0;
          if (!canBring || req.body.bring_retainers !== true) {
            await conn.rollback();
            const names = (canBring ? moving : own).map((r) => `${r.name} (Tier ${r.tier})`).join(', ');
            return reply.status(409).send({
              code: 'RETAINER_DOTS_IN_USE',
              can_bring: canBring,
              error: canBring
                ? `${total} of these dots hold up your own retainers. To contribute them, ${names} must join the coterie too.`
                : `${total} of these dots hold up your own retainers: ${names}. Ask a Storyteller to sort them out before contributing.`,
            });
          }
        }
      }

      const [[row]] = await conn.query('SELECT * FROM coteries WHERE id=? FOR UPDATE', [id]);
      if (!row) { await conn.rollback(); return reply.status(404).send({ error: 'Not found' }); }

      const backgrounds = safeParse(row.backgrounds_json, []);
      const existing = backgrounds.find((b) => b && b.key === key);
      const fromDots = existing ? Number(existing.dots) || 0 : 0;
      const toDots = fromDots + givenDots;
      if (toDots > def.max) {
        await conn.rollback();
        return reply.status(400).send({
          error: `The coterie holds ${def.name} ${fromDots}; adding your ${givenDots} would pass the maximum of ${def.max}.`,
        });
      }
      if (existing) existing.dots = toDots;
      else backgrounds.push({ key, name: def.name, dots: toDots, note: null });

      const members = await loadMembers(conn, id);
      const check = rules.validateCoterie({
        name: row.name,
        memberCount: members.length,
        pointsPerMember: row.points_per_member,
        bonusPoints: row.bonus_points,
        advancementDots: (Number(row.advancement_dots) || 0) + (toDots - fromDots),
        domainId: row.domain_id,
        traits: { chasse: row.chasse, lien: row.lien, portillon: row.portillon },
        backgrounds,
        merits: safeParse(row.merits_json, []),
        flaws: safeParse(row.flaws_json, []),
        // Same as /purchase: post-creation changes may exceed the creation pool.
        rulesOverride: true,
      });
      if (check.errors.length) {
        await conn.rollback();
        return reply.status(400).send({ error: check.errors[0], errors: check.errors });
      }

      await conn.query('UPDATE coteries SET backgrounds_json=?, advancement_dots = advancement_dots + ? WHERE id=?', [
        JSON.stringify(check.backgrounds), toDots - fromDots, id,
      ]);
      await conn.query('UPDATE characters SET sheet=? WHERE id=?', [JSON.stringify(sheet), ch.id]);
      for (const r of moving) await moveRetainerIn(conn, id, r, ch.id);
      await conn.query(
        `INSERT INTO coterie_xp_log
          (coterie_id, user_id, kind, bank_delta, personal_delta, character_id,
           target_type, target_key, target_name, from_dots, to_dots, note)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
        [
          id, req.user.id, 'contribute', 0, 0, ch.id,
          'background', key, def.name, fromDots, toDots,
          `Contributed ${givenDots} dot(s) by ${ch.name || 'a member'}`.slice(0, 500),
        ]
      );

      await conn.commit();

      const [[updated]] = await conn.query('SELECT * FROM coteries WHERE id=?', [id]);
      log.adm('Coterie background contributed', {
        coterie_id: id, by_user_id: req.user.id, character_id: ch.id,
        key, given: givenDots, from: fromDots, to: toDots, retainers_moved: moving.map((r) => r.id),
      });
      reply.send({
        coterie: presentCoterie(updated, members),
        members,
        contributed: { key, name: def.name, dots: toDots, given: givenDots, retainers: moving.map((r) => r.name) },
        warnings: check.warnings,
      });
    } catch (e) {
      await conn.rollback();
      log.err('Coterie contribute failed', { message: e.message, stack: e.stack });
      reply.status(500).send({ error: 'Failed to contribute the background' });
    } finally {
      conn.release();
    }
  });

  /* ================================================================ *
   * Coterie Retainers — sheets for the shared Retainers Background
   * ================================================================ */

  // The coterie's Retainers dots are the budget and each retainer's tier
  // spends from it (split freely: ••••• can be a T3 + a T2). The dots were
  // already paid for — coterie XP, a contribution, or bought before sheets
  // existed — so building or upgrading a sheet here never costs XP. Same
  // edit rights as the rest of the coterie: any member, logged.

  // Locks the coterie row so concurrent builds can't both spend the last dots.
  async function retainerBudget(conn, coterieId, excludeRetainerId = 0) {
    const [[row]] = await conn.query('SELECT backgrounds_json FROM coteries WHERE id=? FOR UPDATE', [coterieId]);
    if (!row) return null;
    const bg = safeParse(row.backgrounds_json, []).find((b) => b && b.key === 'retainers');
    const dots = bg ? Number(bg.dots) || 0 : 0;
    const [[{ used }]] = await conn.query(
      'SELECT COALESCE(SUM(tier),0) AS used FROM retainers WHERE coterie_id=? AND id<>?',
      [coterieId, excludeRetainerId]
    );
    return { dots, free: dots - Number(used) };
  }

  // Returns an error string, or null when the retainer fits the coterie.
  async function checkCoterieRetainer(conn, coterieId, { tier, sheet, domitorId }, budget) {
    if (![1, 2, 3].includes(tier)) return 'Tier must be 1, 2 or 3.';
    if (tier > budget.free) {
      return `The coterie has ${Math.max(0, budget.free)} unassigned Retainers dot(s); a Tier ${tier} retainer needs ${tier}.`;
    }
    const err = validateRetainerSheet(tier, sheet, sheet?.isGhoul === true);
    if (err) return err;
    if (sheet?.isGhoul === true) {
      const members = await loadMembers(conn, coterieId);
      if (!members.some((m) => m.character_id != null && Number(m.character_id) === domitorId)) {
        return 'A ghoul needs a domitor from among the coterie members.';
      }
    }
    return null;
  }

  // House rule: whoever makes a ghoul is its domitor, and only they (or a
  // Storyteller) may rebuild, re-bind or release it. Mortal retainers stay
  // editable by any member. Returns an error string, or null when allowed.
  async function ghoulGuard(conn, coterieId, req, admin, { oldDomitorId, newDomitorId }) {
    if (admin) return null;
    const me = (await loadMembers(conn, coterieId)).find((m) => Number(m.user_id) === Number(req.user.id));
    const mine = me && me.character_id != null ? Number(me.character_id) : null;
    if (oldDomitorId != null && Number(oldDomitorId) !== mine) {
      return "Only this ghoul's domitor (or a Storyteller) can change or release them.";
    }
    if (newDomitorId != null && Number(newDomitorId) !== mine) {
      return 'A ghoul drinks your blood: you can only make a ghoul with yourself as domitor.';
    }
    return null;
  }

  // Players only (Storytellers are free): the domitor gives their highest-rated
  // Discipline and a level 1 power they own. An unchanged gift is not re-checked.
  async function domitorGiftError(conn, admin, input, oldSheet = null) {
    if (admin || input.sheet?.isGhoul !== true) return null;
    const [[dom]] = await conn.query('SELECT sheet FROM characters WHERE id=?', [input.domitorId]);
    return checkGhoulGift(parseSheet(dom && dom.sheet) || {}, input.sheet, oldSheet && splitBlood(oldSheet).own, 'your character');
  }

  // The extras on a coterie ghoul are only ever written by the blood routes:
  // anything the client sends as an extra is dropped here.
  const retainerInput = (body) => {
    const sheet = body && typeof body.sheet === 'object' && body.sheet ? splitBlood(body.sheet).own : null;
    return {
      name: String((body && body.name) || '').trim().slice(0, 255),
      tier: Number(body && body.tier),
      sheet,
      domitorId: sheet?.isGhoul === true ? Number(body.domitor_character_id) || null : null,
    };
  };

  // Every coterie the character's player belongs to, with its Retainers
  // budget and sheets. Coteries holding dots but no sheets (bought before
  // this existed) come back with unassigned dots for the client to build.
  fastify.get('/api/characters/:id/coterie-retainers', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      const charId = Number(req.params.id);
      if (!isAdmin(req.user) && !(await userOwnsCharacter(pool, req.user.id, charId))) {
        return reply.status(403).send({ error: 'Unauthorized' });
      }
      const [coteries] = await pool.query(
        `SELECT c.id, c.name, c.backgrounds_json
           FROM coteries c
           JOIN coterie_members m ON m.coterie_id = c.id
           JOIN characters ch ON ch.user_id = m.user_id
          WHERE ch.id=?
          ORDER BY c.name`,
        [charId]
      );
      const out = [];
      for (const c of coteries) {
        const bg = safeParse(c.backgrounds_json, []).find((b) => b && b.key === 'retainers');
        const [retainers] = await pool.query(
          `SELECT id, coterie_id, domitor_character_id, name, tier, sheet, xp, created_at
             FROM retainers WHERE coterie_id=? ORDER BY tier DESC, name`,
          [c.id]
        );
        for (const r of retainers) { r.sheet = parseSheet(r.sheet); r.trackers = ghoulTrackers(r.sheet || {}); }
        await attachFeeding(pool, retainers);
        out.push({
          id: c.id,
          name: c.name,
          dots: bg ? Number(bg.dots) || 0 : 0,
          note: bg ? bg.note || null : null,
          members: await loadMembers(null, c.id),
          retainers,
        });
      }
      reply.send(out);
    } catch (e) {
      log.err('Failed to get coterie retainers', { message: e.message, character_id: req.params.id });
      reply.status(500).send({ error: 'Failed to fetch coterie retainers' });
    }
  });

  fastify.post('/api/coteries/:id/retainers', { preHandler: [authRequired] }, async (req, reply) => {
    const id = Number(req.params.id);
    const acc = await access(req, id);
    if (!acc.allowed) return reply.status(403).send({ error: 'Not a member of this coterie' });
    const input = retainerInput(req.body);
    if (!input.name) return reply.status(400).send({ error: 'The retainer needs a name.' });
    if (!acc.admin && input.sheet) input.sheet = withSetOnceDates({}, input.sheet, RETAINER_DATES);
    if (input.sheet) input.sheet = keepTrackers(null, input.sheet);

    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      const budget = await retainerBudget(conn, id);
      if (!budget) { await conn.rollback(); return reply.status(404).send({ error: 'Not found' }); }
      const err = await checkCoterieRetainer(conn, id, input, budget)
        || await ghoulGuard(conn, id, req, acc.admin, { newDomitorId: input.domitorId })
        || await domitorGiftError(conn, acc.admin, input);
      if (err) { await conn.rollback(); return reply.status(400).send({ error: err }); }

      const [r] = await conn.query(
        'INSERT INTO retainers (coterie_id, domitor_character_id, name, tier, sheet, xp) VALUES (?,?,?,?,?,0)',
        [id, input.domitorId, input.name, input.tier, JSON.stringify(input.sheet)]
      );
      await conn.commit();
      log.adm('Coterie retainer created', { coterie_id: id, retainer_id: r.insertId, tier: input.tier, by_user_id: req.user.id });
      if (!acc.admin) notifyNewDates(opts, req.user.id, {}, input.sheet, RETAINER_DATES, { retainerName: input.name });
      const [[row]] = await conn.query('SELECT * FROM retainers WHERE id=?', [r.insertId]);
      row.sheet = parseSheet(row.sheet);
      reply.send(row);
    } catch (e) {
      await conn.rollback();
      log.err('Create coterie retainer failed', { message: e.message, coterie_id: id });
      reply.status(500).send({ error: 'Failed to create retainer' });
    } finally {
      conn.release();
    }
  });

  // Rebuild/upgrade/downgrade. Tier changes are checked against the budget
  // with this retainer's own current tier given back first.
  fastify.put('/api/coteries/:id/retainers/:rid', { preHandler: [authRequired] }, async (req, reply) => {
    const id = Number(req.params.id);
    const rid = Number(req.params.rid);
    const acc = await access(req, id);
    if (!acc.allowed) return reply.status(403).send({ error: 'Not a member of this coterie' });
    const input = retainerInput(req.body);

    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      const budget = await retainerBudget(conn, id, rid);
      const [[old]] = await conn.query('SELECT * FROM retainers WHERE id=? AND coterie_id=? FOR UPDATE', [rid, id]);
      if (!budget || !old) { await conn.rollback(); return reply.status(404).send({ error: 'Retainer not found' }); }
      input.name = input.name || old.name;
      if (!acc.admin && input.sheet) input.sheet = withSetOnceDates(parseSheet(old.sheet), input.sheet, RETAINER_DATES);
      if (input.sheet) input.sheet = keepTrackers(parseSheet(old.sheet), input.sheet);
      const err = await ghoulGuard(conn, id, req, acc.admin, {
        oldDomitorId: old.domitor_character_id, newDomitorId: input.domitorId,
      }) || await checkCoterieRetainer(conn, id, input, budget)
        || await domitorGiftError(conn, acc.admin, input, parseSheet(old.sheet))
        || bloodCarryOver(parseSheet(old.sheet), input);
      if (err) { await conn.rollback(); return reply.status(400).send({ error: err }); }

      await conn.query(
        'UPDATE retainers SET name=?, tier=?, sheet=?, domitor_character_id=? WHERE id=?',
        [input.name, input.tier, JSON.stringify(input.sheet), input.domitorId, rid]
      );
      await conn.commit();
      log.adm('Coterie retainer updated', { coterie_id: id, retainer_id: rid, from_tier: old.tier, to_tier: input.tier, by_user_id: req.user.id });
      if (!acc.admin) notifyNewDates(opts, req.user.id, parseSheet(old.sheet), input.sheet, RETAINER_DATES, { retainerName: input.name, createdAt: old.created_at });
      const [[row]] = await conn.query('SELECT * FROM retainers WHERE id=?', [rid]);
      row.sheet = parseSheet(row.sheet);
      reply.send(row);
    } catch (e) {
      await conn.rollback();
      log.err('Update coterie retainer failed', { message: e.message, retainer_id: rid });
      reply.status(500).send({ error: 'Failed to update retainer' });
    } finally {
      conn.release();
    }
  });

  // A rebuild keeps the other members' blood. Returns an error string, or null
  // after merging the old extras into input.sheet.
  function bloodCarryOver(oldSheet, input) {
    const { extras } = splitBlood(oldSheet);
    if (!extras.length) return null;
    if (input.sheet?.isGhoul !== true) {
      return 'Other members have given this ghoul their blood: withdraw it before making them mortal.';
    }
    const clash = extras.find((e) => input.sheet.disciplines && input.sheet.disciplines[e.discipline]);
    if (clash) return `${clash.discipline} already comes from another member's blood; pick a different Discipline.`;
    if (extras.some((e) => e.source === input.domitorId)) {
      return "The new domitor already gives this ghoul their blood; withdraw it first.";
    }
    if (disciplineCount(input.sheet) + extras.length > input.tier) {
      return `A Tier ${input.tier} ghoul holds at most ${input.tier} Discipline(s), and ${extras.length} come from other members' blood. Withdraw one first.`;
    }
    input.sheet = withBlood(input.sheet, extras);
    return null;
  }

  // A member who is not the domitor feeds the ghoul and passes on 1 dot of
  // their highest-rated Discipline with a level 1 power they own (ghoulBlood.js). body: { discipline, power: { name, ... } }
  fastify.post('/api/coteries/:id/retainers/:rid/blood', { preHandler: [authRequired] }, async (req, reply) => {
    const id = Number(req.params.id);
    const rid = Number(req.params.rid);
    const discipline = String((req.body || {}).discipline || '');
    const power = (req.body || {}).power || {};

    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      const fail = async (status, error) => { await conn.rollback(); return reply.status(status).send({ error }); };

      const [[ret]] = await conn.query('SELECT * FROM retainers WHERE id=? AND coterie_id=? FOR UPDATE', [rid, id]);
      if (!ret) return fail(404, 'Retainer not found');
      const sheet = parseSheet(ret.sheet);
      if (sheet?.isGhoul !== true) return fail(400, 'Only a ghoul can take your blood.');

      const me = (await loadMembers(conn, id)).find((m) => Number(m.user_id) === Number(req.user.id));
      if (!me || me.character_id == null) return fail(403, 'Only a coterie member can give their blood.');
      const myId = Number(me.character_id);
      if (myId === Number(ret.domitor_character_id)) {
        return fail(400, 'You are the domitor: your Discipline is chosen when you build the sheet.');
      }

      const { own, extras } = splitBlood(sheet);
      if (extras.some((e) => e.source === myId)) return fail(400, 'Your blood already gives this ghoul a Discipline.');
      if (sheet.disciplines && sheet.disciplines[discipline]) return fail(400, `The ghoul already has ${discipline}.`);
      if (disciplineCount(sheet) >= Number(ret.tier)) {
        return fail(400, `A Tier ${ret.tier} ghoul holds at most ${ret.tier} Discipline(s). It has no room for more blood.`);
      }
      const [[mine]] = await conn.query('SELECT sheet FROM characters WHERE id=?', [myId]);
      const giftErr = giftError(parseSheet(mine && mine.sheet) || {}, discipline, power, 'your character');
      if (giftErr) return fail(400, giftErr);

      const next = withBlood(own, [...extras, { discipline, source: myId, power: cleanPower(power, discipline) }]);
      const err = validateRetainerSheet(Number(ret.tier), next, true, Number(ret.tier));
      if (err) return fail(400, err);

      await conn.query('UPDATE retainers SET sheet=? WHERE id=?', [JSON.stringify(next), rid]);
      await conn.commit();
      log.adm('Coterie ghoul given blood', { coterie_id: id, retainer_id: rid, discipline, by_character_id: myId, by_user_id: req.user.id });
      const [[row]] = await conn.query('SELECT * FROM retainers WHERE id=?', [rid]);
      row.sheet = parseSheet(row.sheet);
      reply.send(row);
    } catch (e) {
      await conn.rollback();
      log.err('Give blood to coterie ghoul failed', { message: e.message, retainer_id: rid });
      reply.status(500).send({ error: 'Failed to give blood' });
    } finally {
      conn.release();
    }
  });

  // The giver, the domitor or a Storyteller takes one extra Discipline back.
  fastify.delete('/api/coteries/:id/retainers/:rid/blood/:discipline', { preHandler: [authRequired] }, async (req, reply) => {
    const id = Number(req.params.id);
    const rid = Number(req.params.rid);
    const discipline = String(req.params.discipline || '');
    const acc = await access(req, id);
    if (!acc.allowed) return reply.status(403).send({ error: 'Not a member of this coterie' });

    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      const fail = async (status, error) => { await conn.rollback(); return reply.status(status).send({ error }); };

      const [[ret]] = await conn.query('SELECT * FROM retainers WHERE id=? AND coterie_id=? FOR UPDATE', [rid, id]);
      if (!ret) return fail(404, 'Retainer not found');
      const { own, extras } = splitBlood(parseSheet(ret.sheet));
      const gift = extras.find((e) => e.discipline === discipline);
      if (!gift) return fail(404, `${discipline} is not another member's blood on this ghoul.`);

      if (!acc.admin) {
        const me = (await loadMembers(conn, id)).find((m) => Number(m.user_id) === Number(req.user.id));
        const myId = me && me.character_id != null ? Number(me.character_id) : null;
        if (myId !== gift.source && myId !== Number(ret.domitor_character_id)) {
          return fail(403, 'Only the member who gave this blood, the domitor or a Storyteller can take it back.');
        }
      }

      const next = withBlood(own, extras.filter((e) => e !== gift));
      await conn.query('UPDATE retainers SET sheet=? WHERE id=?', [JSON.stringify(next), rid]);
      await conn.commit();
      log.adm('Coterie ghoul blood withdrawn', { coterie_id: id, retainer_id: rid, discipline, source_character_id: gift.source, by_user_id: req.user.id });
      const [[row]] = await conn.query('SELECT * FROM retainers WHERE id=?', [rid]);
      row.sheet = parseSheet(row.sheet);
      reply.send(row);
    } catch (e) {
      await conn.rollback();
      log.err('Withdraw blood from coterie ghoul failed', { message: e.message, retainer_id: rid });
      reply.status(500).send({ error: 'Failed to withdraw blood' });
    } finally {
      conn.release();
    }
  });

  fastify.delete('/api/coteries/:id/retainers/:rid', { preHandler: [authRequired] }, async (req, reply) => {
    const id = Number(req.params.id);
    const rid = Number(req.params.rid);
    const acc = await access(req, id);
    if (!acc.allowed) return reply.status(403).send({ error: 'Not a member of this coterie' });
    try {
      const [[old]] = await pool.query('SELECT name, tier, domitor_character_id FROM retainers WHERE id=? AND coterie_id=?', [rid, id]);
      if (!old) return reply.status(404).send({ error: 'Retainer not found' });
      const err = await ghoulGuard(null, id, req, acc.admin, { oldDomitorId: old.domitor_character_id });
      if (err) return reply.status(403).send({ error: err });
      await pool.query('DELETE FROM retainers WHERE id=?', [rid]);
      log.adm('Coterie retainer released', { coterie_id: id, retainer_id: rid, name: old.name, tier: old.tier, by_user_id: req.user.id });
      reply.send({ ok: true });
    } catch (e) {
      log.err('Delete coterie retainer failed', { message: e.message, retainer_id: rid });
      reply.status(500).send({ error: 'Failed to release retainer' });
    }
  });

  // Personal retainer row -> coterie row. A ghoul keeps its original domitor.
  async function moveRetainerIn(conn, coterieId, ret, ownerCharId) {
    const isGhoul = parseSheet(ret.sheet)?.isGhoul === true;
    await conn.query(
      'UPDATE retainers SET coterie_id=?, character_id=NULL, domitor_character_id=?, is_favorite=0 WHERE id=?',
      [coterieId, isGhoul ? ownerCharId : null, ret.id]
    );
  }

  // Moves one of the caller's personal retainers (sheet, avatar and all) into
  // the coterie — the follow-up to contributing a Retainers Background.
  fastify.post('/api/coteries/:id/retainers/transfer', { preHandler: [authRequired] }, async (req, reply) => {
    const id = Number(req.params.id);
    const rid = Number(req.body && req.body.retainer_id);
    const acc = await access(req, id);
    if (!acc.allowed) return reply.status(403).send({ error: 'Not a member of this coterie' });

    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      const budget = await retainerBudget(conn, id);
      const [[ret]] = await conn.query(
        `SELECT r.*, c.user_id FROM retainers r JOIN characters c ON c.id = r.character_id
          WHERE r.id=? FOR UPDATE`,
        [rid]
      );
      if (!budget || !ret || (!acc.admin && Number(ret.user_id) !== Number(req.user.id))) {
        await conn.rollback();
        return reply.status(404).send({ error: 'Retainer not found' });
      }
      if (ret.tier > budget.free) {
        await conn.rollback();
        return reply.status(400).send({
          error: `The coterie has ${Math.max(0, budget.free)} unassigned Retainers dot(s); ${ret.name} is Tier ${ret.tier}.`,
        });
      }
      await moveRetainerIn(conn, id, ret, ret.character_id);
      await conn.commit();
      log.adm('Retainer transferred to coterie', { coterie_id: id, retainer_id: rid, from_character_id: ret.character_id, by_user_id: req.user.id });
      reply.send({ ok: true });
    } catch (e) {
      await conn.rollback();
      log.err('Transfer retainer to coterie failed', { message: e.message, retainer_id: rid });
      reply.status(500).send({ error: 'Failed to transfer retainer' });
    } finally {
      conn.release();
    }
  });

  /* ================================================================ *
   * Delete
   * ================================================================ */

  /* ================================================================ *
   * Dormancy deadline — a Calendar date, set from the admin Calendar
   * ================================================================ */

  fastify.patch('/api/coteries/:id/dissolve-at', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    const raw = req.body?.dissolve_at;
    const when = new Date(raw);
    if (!raw || isNaN(when.getTime())) return reply.status(400).send({ error: 'Pick a valid date.' });
    if (when <= new Date()) return reply.status(400).send({ error: 'The deadline must be in the future.' });
    try {
      const id = Number(req.params.id);
      const result = await lifecycle.setDeadline(pool, id, when);
      if (result === 'not_found') return reply.status(404).send({ error: 'Not found' });
      if (result === 'not_dormant') return reply.status(409).send({ error: 'Only a dormant coterie has a deadline.' });
      log.adm('Coterie dissolution deadline moved', { coterie_id: id, dissolve_at: when.toISOString(), by_user_id: req.user.id });
      reply.send({ ok: true, dissolve_at: when });
    } catch (e) {
      log.err('Set coterie deadline failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to move the deadline' });
    }
  });

  fastify.delete('/api/coteries/:id', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const id = Number(req.params.id);
      await pool.query('DELETE FROM coteries WHERE id=?', [id]);
      log.adm('Coterie deleted', { id, by_user_id: req.user.id });
      reply.send({ ok: true });
    } catch (e) {
      log.err('Delete coterie failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to delete coterie' });
    }
  });
};

module.exports.presentCoterie = presentCoterie;
