// routes/camarilla.js
//
// The Camarilla hierarchy roster — public view and the Storyteller editor.

const { MAIN_COURT, parseTitles, getCourtContext } = require('../services/courtOffices');
const { parseSheet } = require('../utils/sheet');
const coterieLifecycle = require('../services/coterieLifecycle');

// A retired character (no account playing it) stays on the court roster with
// its fate: the dead, the departed, the missing, the exiled, the hunted. One
// retired with no fate flag is left off, or it would read as a living member.
const RETIRED_WITH_FATE = '(c.is_deceased = 1 OR c.is_left = 1 OR c.is_missing = 1 OR c.is_exiled = 1 OR c.is_bloodhunted = 1)';
// The character a GDPR-erased player had in play stays a member until the story
// ends it (services/userErasure.js stamps erased_at with its retired_at).
const ERASED_IN_PLAY = 'EXISTS (SELECT 1 FROM users eu WHERE eu.id = c.retired_user_id AND eu.erased_at = c.retired_at)';

module.exports = async function (fastify, opts) {
  const { pool, log, authRequired, requireAdmin } = opts;

  /* --- Camarilla Hierarchy API --- */

  // 1. Fetch combined roster (Admin). Every archived character, fate or not: one archived from
  // Admin > Characters without a fate must be found here to be marked deceased/left (char 30, 12-17).
  // The players' roster (2.) keeps RETIRED_WITH_FATE.
  fastify.get('/api/admin/camarilla/roster', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const [players] = await pool.query(
        `SELECT c.id, c.user_id, c.name, c.clan, c.camarilla_titles as titles, c.status, c.image_url, 
              c.is_ex, c.is_deceased, c.is_hidden, c.is_left, c.is_called, c.is_missing, c.is_exiled, c.is_bloodhunted, 
              'player' as type,
              c.avatar_url AS saved_avatar_url, c.avatar_url_thumb AS saved_avatar_thumb,
              (u.avatar_url IS NOT NULL OR u.avatar_url_thumb IS NOT NULL OR c.avatar_url IS NOT NULL) as has_avatar,
              c.sheet
       FROM characters c
       LEFT JOIN users u ON c.user_id = u.id
       WHERE (c.user_id IS NOT NULL OR c.retired_user_id IS NOT NULL)
         AND (c.retired_user_id IS NOT NULL OR c.is_bloodhunted = 1 OR c.is_deceased = 1 OR c.is_missing = 1 OR c.sheet IS NULL OR (JSON_EXTRACT(c.sheet, '$.is_active') = true OR JSON_UNQUOTE(JSON_EXTRACT(c.sheet, '$.is_active')) IN ('true', '1')))`
      );
      const [npcs] = await pool.query(
        `SELECT n.id, NULL as user_id, n.name, n.clan, n.camarilla_titles as titles, n.status, n.image_url, 
              n.is_ex, n.is_deceased, n.is_hidden, n.is_left, n.is_called, n.is_missing, n.is_exiled, n.is_bloodhunted, 
              'npc' as type,
              (n.avatar_url IS NOT NULL OR n.avatar_url_thumb IS NOT NULL) as has_avatar
       FROM npcs n`
      );

      const format = (list) => list
        .filter(item => item.type !== 'player' || !item.user_id || Boolean(item.is_bloodhunted || item.is_deceased || item.is_missing) || (!item.sheet ? true : parseSheet(item.sheet).is_active === true))
        .map(({ sheet, ...item }) => ({
          ...item,
          titles: typeof item.titles === 'string' ? JSON.parse(item.titles) : (item.titles || []),
          is_ex: !!item.is_ex,
          is_deceased: !!item.is_deceased,
          is_hidden: !!item.is_hidden,
          is_left: !!item.is_left,
          is_called: !!item.is_called,
          is_missing: !!item.is_missing,
          is_exiled: !!item.is_exiled,
          is_bloodhunted: !!item.is_bloodhunted,
          has_avatar: Boolean(item.has_avatar),
          is_active: sheet ? parseSheet(sheet).is_active === true : true
        }));

      const combined = [...format(players), ...format(npcs)];
      combined.sort((a, b) => {
        const statusDiff = (b.status || 0) - (a.status || 0);
        if (statusDiff !== 0) return statusDiff;
        const clanDiff = (a.clan || '').localeCompare(b.clan || '');
        if (clanDiff !== 0) return clanDiff;
        return (a.name || '').localeCompare(b.name || '');
      });

      reply.send({ roster: combined, main_court: MAIN_COURT });
    } catch (e) {
      log.err('Admin roster fetch failed', { message: e.message });
      reply.status(500).send({ error: e.message });
    }
  });

  // GET: Publicly accessible roster
  fastify.get('/api/camarilla/roster', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      const [players] = await pool.query(
        `SELECT c.id, c.user_id, c.name, c.clan, c.camarilla_titles as titles, c.status, c.image_url, 
              c.is_ex, c.is_deceased, c.is_hidden, c.is_left, c.is_called, c.is_missing, c.is_exiled, c.is_bloodhunted, 
              'player' as type,
              c.avatar_url AS saved_avatar_url, c.avatar_url_thumb AS saved_avatar_thumb,
              (u.avatar_url IS NOT NULL OR u.avatar_url_thumb IS NOT NULL OR c.avatar_url IS NOT NULL) as has_avatar,
              c.sheet
       FROM characters c
       LEFT JOIN users u ON c.user_id = u.id
       WHERE (c.user_id IS NOT NULL OR ${RETIRED_WITH_FATE} OR ${ERASED_IN_PLAY})
         AND (c.is_bloodhunted = 1 OR c.is_deceased = 1 OR c.is_missing = 1 OR c.sheet IS NULL OR (JSON_EXTRACT(c.sheet, '$.is_active') = true OR JSON_UNQUOTE(JSON_EXTRACT(c.sheet, '$.is_active')) IN ('true', '1')))`
      );
      const [npcs] = await pool.query(
        `SELECT n.id, NULL as user_id, n.name, n.clan, n.camarilla_titles as titles, n.status, n.image_url, 
              n.is_ex, n.is_deceased, n.is_hidden, n.is_left, n.is_called, n.is_missing, n.is_exiled, n.is_bloodhunted, 
              'npc' as type,
              (n.avatar_url IS NOT NULL OR n.avatar_url_thumb IS NOT NULL) as has_avatar
       FROM npcs n`
      );

      const format = (list) => list
        .filter(item => item.type !== 'player' || Boolean(item.is_bloodhunted || item.is_deceased || item.is_missing) || (!item.sheet ? true : parseSheet(item.sheet).is_active === true))
        .map(({ sheet, ...item }) => ({
          ...item,
          titles: typeof item.titles === 'string' ? JSON.parse(item.titles) : (item.titles || []),
          is_ex: !!item.is_ex,
          is_deceased: !!item.is_deceased,
          is_hidden: !!item.is_hidden,
          is_left: !!item.is_left,
          is_called: !!item.is_called,
          is_missing: !!item.is_missing,
          is_exiled: !!item.is_exiled,
          is_bloodhunted: !!item.is_bloodhunted,
          has_avatar: Boolean(item.has_avatar),
          is_active: sheet ? parseSheet(sheet).is_active === true : true
        }));

      const combined = [...format(players), ...format(npcs)];
      combined.sort((a, b) => {
        const statusDiff = (b.status || 0) - (a.status || 0);
        if (statusDiff !== 0) return statusDiff;
        const clanDiff = (a.clan || '').localeCompare(b.clan || '');
        if (clanDiff !== 0) return clanDiff;
        return (a.name || '').localeCompare(b.name || '');
      });

      const isHarpy = await isHarpyOrAdmin(req.user);

      reply.send({ roster: combined, main_court: MAIN_COURT, is_harpy: isHarpy, can_manage_status: isHarpy });
    } catch (e) {
      log.err('Public roster fetch failed', { message: e.message });
      reply.status(500).send({ error: "Failed to load the Court hierarchy." });
    }
  });

  // Same rule as every other court power (services/courtOffices.js CAN.harpy): a court
  // user holding the Harpy or Assistant Harpy office, or an admin. A title alone no
  // longer counts; the account must be a court user, like for every other office.
  async function isHarpyOrAdmin(user) {
    return !!user && (await getCourtContext(user)).can.harpy;
  }

  // 2. Update status, titles, image_url, or modifiers (Admin only)
  fastify.patch('/api/admin/camarilla/update', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    const { id, type, field, value } = req.body || {};
    const table = type === 'player' ? 'characters' : 'npcs';

    let dbField, dbValue;

    if (field === 'titles') {
      dbField = 'camarilla_titles';
      dbValue = JSON.stringify(value);
    } else if (field === 'image_url') {
      dbField = 'image_url';
      dbValue = value;
      // Use a quick array check for all boolean flags
    } else if (['is_ex', 'is_deceased', 'is_hidden', 'is_bloodhunted', 'is_left', 'is_called', 'is_missing', 'is_exiled'].includes(field)) {
      dbField = field;
      dbValue = value ? 1 : 0;
    } else {
      // If it's not any of the above, it's the status slider
      dbField = 'status';
      dbValue = Math.max(0, Math.min(5, parseInt(value, 10) || 0));
    }

    try {
      await pool.query(`UPDATE ${table} SET ${dbField} = ? WHERE id = ?`, [dbValue, id]);
      log.adm(`Updated Camarilla ${field}`, { type, id, value: dbValue, by_user: req.user.id });
      // A character leaving play leaves its coterie and takes its contributions
      // with it. If this fails, the coterie job catches it on its next run.
      if (type === 'player' && dbValue === 1 && coterieLifecycle.OUT_OF_PLAY_FLAGS.includes(dbField)) {
        await coterieLifecycle.characterLeftPlay(pool, id)
          .catch((e) => log.err('Coterie removal after leaving play failed', { character_id: id, message: e.message }));
      }
      // Titles (or ex-status) on a player can change whether their account should
      // be a court user; hand the editor a hint so it can offer to fix the role.
      let court_access = null;
      if (type === 'player' && (field === 'titles' || field === 'is_ex' || field === 'is_deceased')) {
        const [[c]] = await pool.query('SELECT user_id FROM characters WHERE id = ?', [id]);
        if (c?.user_id) court_access = (await courtAccessMismatches(c.user_id))[0] || null;
      }
      reply.send({ ok: true, court_access });
    } catch (e) {
      log.err('Camarilla update failed', { message: e.message });
      reply.status(500).send({ error: "Database update failed" });
    }
  });

  // 3. Dedicated Harpy Status Updater Endpoint
  fastify.patch('/api/camarilla/status', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      const allowed = await isHarpyOrAdmin(req.user);
      if (!allowed) {
        log.warn('Status update denied: user is not a Harpy', { user_id: req.user?.id, role: req.user?.role });
        return reply.status(403).send({ error: 'Harpy clearance required' });
      }

      const { id, type, status, delta, value } = req.body || {};
      const numId = parseInt(id, 10);
      if (!numId || (type !== 'player' && type !== 'npc')) {
        return reply.status(400).send({ error: 'Invalid kindred identifier or type' });
      }

      const table = type === 'player' ? 'characters' : 'npcs';

      let clampedStatus;
      if (status !== undefined || value !== undefined) {
        const raw = status !== undefined ? status : value;
        const targetStatus = parseInt(raw, 10);
        if (Number.isNaN(targetStatus)) {
          return reply.status(400).send({ error: 'Status must be a number' });
        }
        clampedStatus = Math.max(0, Math.min(5, targetStatus));
        const [r] = await pool.query(`UPDATE ${table} SET status = ? WHERE id = ?`, [clampedStatus, numId]);
        if (!r.affectedRows) return reply.status(404).send({ error: 'Kindred record not found' });
      } else if (delta !== undefined) {
        const numDelta = parseInt(delta, 10);
        if (Number.isNaN(numDelta)) {
          return reply.status(400).send({ error: 'Delta must be a number' });
        }
        // One statement, so two Harpies nudging the same Kindred at once both
        // count (read-then-write lost one of the two changes).
        const [r] = await pool.query(
          `UPDATE ${table} SET status = LEAST(5, GREATEST(0, COALESCE(status, 1) + ?)) WHERE id = ?`,
          [numDelta, numId]
        );
        if (!r.affectedRows) return reply.status(404).send({ error: 'Kindred record not found' });
        const [[row]] = await pool.query(`SELECT status FROM ${table} WHERE id = ?`, [numId]);
        clampedStatus = row.status;
      } else {
        return reply.status(400).send({ error: 'Status or delta required' });
      }
      log.adm('Camarilla status updated by Harpy', { user_id: req.user.id, target_id: numId, type, status: clampedStatus });

      reply.send({ ok: true, id: numId, type, status: clampedStatus });
    } catch (e) {
      log.err('Status update failed', { message: e.message });
      reply.status(500).send({ error: 'Database update failed' });
    }
  });

  // Accounts whose role disagrees with the Hierarchy: holds a main-court office
  // but is a plain user, or is a court user holding none. Admins are never touched.
  async function courtAccessMismatches(onlyUserId = null) {
    const [rows] = await pool.query(
      `SELECT u.id AS user_id, u.role, u.display_name, c.name, c.camarilla_titles, c.is_ex, c.is_deceased, c.sheet
         FROM users u LEFT JOIN characters c ON c.user_id = u.id
        WHERE u.role IN ('user','courtuser') ${onlyUserId ? 'AND u.id = ?' : ''}`,
      onlyUserId ? [onlyUserId] : []
    );
    const byUser = new Map();
    for (const r of rows) {
      const u = byUser.get(r.user_id) || { user_id: r.user_id, role: r.role, name: r.name || r.display_name, offices: [] };
      const isDeactivated = r.sheet ? parseSheet(r.sheet).is_active === false : false;
      if (!r.is_ex && !r.is_deceased && !isDeactivated) u.offices.push(...parseTitles(r.camarilla_titles).filter(t => MAIN_COURT.includes(t)));
      byUser.set(r.user_id, u);
    }
    return [...byUser.values()]
      .map(u => ({ ...u, suggested_role: u.offices.length ? 'courtuser' : 'user' }))
      .filter(u => u.suggested_role !== u.role);
  }

  fastify.get('/api/admin/camarilla/court-access', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    reply.send({ mismatches: await courtAccessMismatches() });
  });
};
