// routes/downtimes.js
//
// Downtime actions: player submission and quota, Storyteller resolution, and
// the chronicle-wide downtime configuration.
const { getSetting, setSetting } = require('../utils/settings');
const { startOfMonth, endOfMonth, feedingFromPredator } = require('../services/format');
const { getCycleInfo, resolveCurrentFeedingCycle } = require('../utils/feedingCycle');
const { parseSheet } = require('../utils/sheet');
const { sendPushNotification } = require('../services/push');
const {
  deadlineEnd, submissionState, syncSettingsToActiveCycle, applyActiveCycle, readCycles, findActiveIndex, withDefaultDates, withStableIds,
  releasePendingAndNotify, broadcastMassDowntimeDiscordAnnouncement, dateOnly, ACTIONS_PER_CYCLE, cycleWindow, checkSubmission,
} = require('../services/downtimeSchedule');

const FINAL_STATUSES = ['resolved', 'resolved in scene'];
const actionName = (title) => String(title || 'your action').replace(/^\[PROJECT\]\s*/, '');

const MIKE_ID = 3;
const RESOLVER_NAME_SQL = `CASE 
  WHEN d.resolved_collab = 1 THEN 'Mike & Kikos'
  WHEN res.id = 3 OR LOWER(TRIM(res.display_name)) = 'admin' THEN 'Mike'
  WHEN res.id = 5 OR LOWER(TRIM(res.display_name)) = 'st kikos' THEN 'Kikos'
  ELSE res.display_name 
END`;

// Push to the player who owns a downtime ("downtimes" category: Notification settings; follows "system" until set).
async function notifyOwner(pool, downtime, title, body) {
  const [[row]] = await pool.query('SELECT user_id FROM characters WHERE id = ?', [downtime.character_id]);
  if (row) sendPushNotification(row.user_id, title, body, { url: '/downtimes' }, 'downtimes');
}

// Scene ids are `scene_<ms timestamp>_<rand>`: order by the timestamp. Must match the sort of
// allSceneIds in front/src/features/admin/AdminDowntimesTab.jsx so "Scene N" agrees on both sides.
function compareSceneIds(a, b) {
  const key = (id) => Number((/^scene_(\d+)/.exec(String(id)) || [])[1]) || 0;
  return (key(a) - key(b)) || String(a).localeCompare(String(b));
}

module.exports = async function (fastify, opts) {
  const { pool, log, authRequired, requireAdmin, imageClient, sharp, uploadLimiter, broadcastNtfyAlert } = opts;

  function formatResolutionImages(row) {
    if (Array.isArray(row.resolution_images)) return row.resolution_images;
    if (typeof row.resolution_images === 'string') {
      try {
        const parsed = JSON.parse(row.resolution_images);
        if (Array.isArray(parsed)) return parsed;
      } catch (_) {}
    }
    if (row.resolution_image_url) {
      return [{ url: row.resolution_image_url, name: row.resolution_image_name || 'Resolution Attachment' }];
    }
    return [];
  }

  /* -------------------- Downtimes -------------------- */
  // My quota this cycle
  fastify.get('/api/downtimes/quota', { preHandler: [authRequired] }, async (req, reply) => {
    const [chars] = await pool.query('SELECT id FROM characters WHERE user_id=?', [req.user.id]);
    const ch = chars[0];
    if (!ch) {
      log.dt('Quota check (no character)', { user_id: req.user.id });
      return reply.send({ used: 0, limit: ACTIONS_PER_CYCLE });
    }

    const { from, to } = await cycleWindow();

    const [rows] = await pool.query(
      "SELECT COUNT(*) AS c FROM downtimes WHERE character_id=? AND created_at >= ? AND created_at <= ? AND status <> 'rejected'",
      [ch.id, from, to]
    );
    const [standardState, projectState, standardCheck] = await Promise.all([
      submissionState({ isProject: false, characterId: ch.id, from, to }),
      submissionState({ isProject: true, characterId: ch.id, from, to }),
      checkSubmission({ characterId: ch.id }),
    ]);
    log.dt('Quota check', { user_id: req.user.id, used: rows[0].c, limit: ACTIONS_PER_CYCLE });
    reply.send({
      used: rows[0].c,
      limit: ACTIONS_PER_CYCLE,
      // null = open; otherwise why the form is closed ('closed' | 'phase' | 'not_open' | 'deadline')
      closed_reason: { standard: standardState.reason, project: projectState.reason },
      late_slots: { standard: standardState.lateSlots, project: projectState.lateSlots },
      // Why one more standard action (or an XP-trained dot) would be refused right now; null = it wouldn't.
      submit_block: standardCheck.error ? { code: standardCheck.code, message: standardCheck.error } : null,
    });
  });

  // PUT /api/downtimes/:id — Edit a project/downtime submission
  fastify.put('/api/downtimes/:id', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      const { id } = req.params;
      const { title, body } = req.body;

      // 1. Verify ownership by joining downtimes with characters
      const [rows] = await pool.query(`
      SELECT dt.*, c.user_id 
      FROM downtimes dt 
      JOIN characters c ON dt.character_id = c.id
      WHERE dt.id = ? AND c.user_id = ?
    `, [id, req.user.id]);

      if (rows.length === 0) {
        return reply.status(404).send({ error: 'Submission not found or unauthorized' });
      }

      const submission = rows[0];

      // 2. Only allow edits if status is 'submitted' or 'needs a scene' (stored as 'Needs a Scene', hence lowercase)
      const editStatus = String(submission.status || '').toLowerCase();
      if (editStatus !== 'submitted' && editStatus !== 'needs a scene') {
        return reply.status(400).send({ error: 'You can only edit actions that are not yet approved or resolved.' });
      }

      // 3. Check against the CORRECT global deadline setting
      // Determine if the action being edited is a project based on its current title
      const isProject = submission.title && submission.title.startsWith('[PROJECT]');
      const deadlineKey = isProject ? 'project_deadline' : 'downtime_deadline';

      const deadlineStr = await getSetting(deadlineKey, null);

      // Check if the specific deadline for this type of action has passed (runs through the end of that day).
      // Actions the ST sent back to "submitted" stay editable after the deadline.
      const dlEnd = deadlineEnd(deadlineStr);
      if (dlEnd && dlEnd < new Date() && !submission.reopened_at) {
        return reply.status(400).send({
          error: `The deadline for ${isProject ? 'project' : 'action'} submissions has passed.`
        });
      }

      // 4. Perform update
      await pool.query(
        'UPDATE downtimes SET title = ?, body = ? WHERE id = ?',
        [title || submission.title, body || submission.body, id]
      );

      reply.send({ success: true, message: 'Action updated successfully' });
    } catch (e) {
      console.error('Failed to update downtime/project:', e);
      reply.status(500).send({ error: 'Internal server error while updating submission' });
    }
  });

  // PATCH /api/downtimes/read-batch - Mark multiple downtimes as read
  fastify.patch('/api/downtimes/read-batch', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      const { ids } = req.body || {};
      if (!Array.isArray(ids) || ids.length === 0) return reply.send({ success: true });

      // Verify ownership and get data
      const [rows] = await pool.query(
        `SELECT dt.*, c.name as char_name 
       FROM downtimes dt 
       JOIN characters c ON dt.character_id = c.id 
       WHERE dt.id IN (?) AND c.user_id = ? AND dt.is_read = 0`,
        [ids, req.user.id]
      );

      if (rows.length === 0) {
        return reply.send({ success: true });
      }

      const validIds = rows.map(r => r.id);
      await pool.query('UPDATE downtimes SET is_read = 1 WHERE id IN (?)', [validIds]);

      const charName = rows[0].char_name;
      const titles = rows.map(dt => dt.title.replace('[PROJECT] ', ''));

      let msg = `**${charName}** has read their downtime resolution for:\n\n`;
      titles.forEach(t => {
        msg += `> *${t}*\n`;
      });

      broadcastNtfyAlert(msg, {
        title: 'Downtime Read',
        tags: 'eyes,vampire',
        priority: 'default',
        requiresSubscription: 'downtimes'
      }).catch(() => { });

      reply.send({ success: true, updated: validIds.length });
    } catch (e) {
      req.log.error(e);
      reply.status(500).send({ error: 'Failed to mark as read' });
    }
  });

  // List my downtimes
  fastify.get('/api/downtimes/mine', { preHandler: [authRequired] }, async (req, reply) => {
    const [[char]] = await Promise.all([
      pool.query('SELECT * FROM characters WHERE user_id=?', [req.user.id]),
    ]);
    if (!char?.[0]) {
      log.dt('List mine (no character)', { user_id: req.user.id });
      return reply.send({ downtimes: [] });
    }

    const [rows] = await pool.query(
      `SELECT d.*, ${RESOLVER_NAME_SQL} AS resolved_by_name
       FROM downtimes d
       LEFT JOIN users res ON res.id = d.resolved_by
       WHERE d.character_id=?
       ORDER BY d.created_at DESC`,
      [char[0].id]
    );

    const massReleaseMode = await getSetting('downtime_mass_release_mode', 'false');
    const massReleaseDate = await getSetting('downtime_mass_release_date', null);
    const activePhase = await getSetting('downtime_active_phase', 'standard');

    let isMassReleaseActive = false;
    if (massReleaseMode === 'true' && massReleaseDate) {
      const releaseTime = new Date(massReleaseDate).getTime();
      if (!isNaN(releaseTime) && Date.now() < releaseTime) {
        isMassReleaseActive = true;
      }
    }

    let currentCycleStart = null;
    try {
      const cycleInfo = await resolveCurrentFeedingCycle();
      if (cycleInfo?.cycleStart && !isNaN(cycleInfo.cycleStart.getTime())) {
        currentCycleStart = cycleInfo.cycleStart;
      }
    } catch (e) {}

    if (!currentCycleStart) {
      try {
        const openingStr = await getSetting('downtime_opening', null);
        if (openingStr) {
          const parsed = new Date(openingStr);
          if (!isNaN(parsed.getTime())) {
            currentCycleStart = parsed;
          }
        }
      } catch (e) {}
    }

    if (!isMassReleaseActive) {
      const unreleasedIds = rows.filter(r => r.is_released === 0 || r.is_released === false).map(r => r.id);
      if (unreleasedIds.length > 0) {
        pool.query('UPDATE downtimes SET is_released = 1 WHERE id IN (?)', [unreleasedIds]).catch(() => {});
      }
    }

    const sceneIds = [...new Set(rows.map(r => r.scene_id).filter(Boolean))];
    let participantsByScene = {};
    const sceneNumberById = {};
    if (sceneIds.length > 0) {
      // Only actions still in a scene status count: switching one to Approved keeps its scene_id
      // (so it can be moved back), but that character must stop showing up as a scene partner.
      const [participantRows] = await pool.query(
        `SELECT d.id AS downtime_id, d.scene_id, d.character_id, c.user_id, c.name AS char_name, c.clan, u.display_name AS player_name,
                (u.avatar_url IS NOT NULL OR u.avatar_url_thumb IS NOT NULL) AS has_avatar
         FROM downtimes d
         JOIN characters c ON c.id = d.character_id
         JOIN users u ON u.id = c.user_id
         WHERE d.scene_id IN (?) AND LOWER(d.status) IN ('needs a scene', 'resolved in scene')`,
        [sceneIds]
      );
      for (const p of participantRows) {
        if (!participantsByScene[p.scene_id]) {
          participantsByScene[p.scene_id] = [];
        }
        participantsByScene[p.scene_id].push(p);
      }

      // Same "Scene N" numbering as the admin Live Event Scenes board (AdminDowntimesTab allSceneIds):
      // every scene that still holds a scene action, oldest first by the timestamp inside its id.
      const [allScenes] = await pool.query(
        `SELECT DISTINCT d.scene_id
         FROM downtimes d
         JOIN characters c ON c.id = d.character_id
         JOIN users u ON u.id = c.user_id
         WHERE d.scene_id IS NOT NULL AND LOWER(d.status) IN ('needs a scene', 'resolved in scene')`
      );
      allScenes.map(s => s.scene_id).sort(compareSceneIds).forEach((id, i) => { sceneNumberById[id] = i + 1; });
    }

    rows.forEach(r => {
      let pendingRelease = false;
      const pastCycle = Boolean(currentCycleStart && new Date(r.created_at).getTime() < currentCycleStart.getTime());
      r.is_past_cycle = pastCycle;

      if (isMassReleaseActive) {
        const alreadyRead = r.is_read === 1 || r.is_read === true;
        const isProject = r.title && r.title.startsWith('[PROJECT]');
        const projectMismatch = isProject && activePhase === 'standard';

        if (!alreadyRead && !projectMismatch && !pastCycle) {
          const s = String(r.status || '').toLowerCase();
          const isResolvedOrApproved = ['resolved', 'approved', 'rejected', 'resolved in scene'].includes(s) || s.startsWith('approved');
          if (isResolvedOrApproved || r.gm_resolution) {
            pendingRelease = true;
          }
        }
      }

      r.is_pending_release = pendingRelease;

      if (pendingRelease) {
        r.gm_resolution = null;
        r.gm_notes = null;
        r.resolved_by_name = null;
        r.resolution_image_url = null;
        r.resolution_image_name = null;
        r.resolution_images = [];
      } else {
        r.resolution_images = formatResolutionImages(r);
      }

      if (r.status && r.status.toLowerCase().startsWith('approved')) {
        r.status = 'approved';
      }

      if (r.scene_id && participantsByScene[r.scene_id]) {
        const others = [];
        const all = [];
        const seenCharIds = new Set();
        for (const p of participantsByScene[r.scene_id]) {
          if (!seenCharIds.has(p.character_id)) {
            seenCharIds.add(p.character_id);
            const item = {
              character_id: p.character_id,
              user_id: p.user_id,
              has_avatar: Boolean(p.has_avatar),
              char_name: p.char_name,
              player_name: p.player_name,
              clan: p.clan,
              is_me: p.character_id === char[0].id,
            };
            all.push(item);
            if (p.character_id !== char[0].id) {
              others.push(item);
            }
          }
        }
        r.scene_participants = others;
        r.scene_all_participants = all;
      } else {
        r.scene_participants = [];
        r.scene_all_participants = [];
      }
      r.scene_number = (r.scene_id && sceneNumberById[r.scene_id]) || null;
    });

    log.dt('List mine', { user_id: req.user.id, count: rows.length });
    reply.send({ downtimes: rows });
  });

  // Create downtime (3 per cycle; auto feeding type)
  fastify.post('/api/downtimes', { preHandler: [authRequired] }, async (req, reply) => {
  const { title, body, feeding_type } = req.body;
    if (!title || !body) {
      log.warn('Downtime create missing fields', { user_id: req.user.id });
      return reply.status(400).send({ error: 'Title and body required' });
    }

    const isProjectSubmission = title.startsWith('[PROJECT]');
    const [chars] = await pool.query('SELECT * FROM characters WHERE user_id=?', [req.user.id]);
    const ch = chars[0];
    if (!ch) {
      log.warn('Downtime create without character', { user_id: req.user.id });
      return reply.status(400).send({ error: 'Create a character first' });
    }

    // Feeding gate, phase/window/deadline and the per-cycle limit.
    const { error: blocked } = await checkSubmission({ characterId: ch.id, isProject: isProjectSubmission });
    if (blocked) {
      log.warn('Downtime submission refused', { user_id: req.user.id, reason: blocked });
      return reply.status(400).send({ error: blocked });
    }

    let defaultFeed = feeding_type;
    if (!defaultFeed) {
      let pred = null;
      if (ch.sheet) {
        const parsed = parseSheet(ch.sheet);
        pred = parsed?.predator_type || parsed?.predatorType || null;
      }
      defaultFeed = feedingFromPredator(pred);
    }

    const massReleaseMode = await getSetting('downtime_mass_release_mode', 'false');
    const massReleaseDate = await getSetting('downtime_mass_release_date', null);
    let initialReleased = 1;
    if (massReleaseMode === 'true' && massReleaseDate) {
      const releaseTime = new Date(massReleaseDate).getTime();
      if (!isNaN(releaseTime) && Date.now() < releaseTime) {
        initialReleased = 0;
      }
    }

    const [r] = await pool.query(
      'INSERT INTO downtimes (character_id, title, feeding_type, body, is_released) VALUES (?,?,?,?,?)',
      [ch.id, title, defaultFeed || null, body, initialReleased]
    );
    const [rows] = await pool.query('SELECT * FROM downtimes WHERE id=?', [r.insertId]);
    log.dt('Downtime created', { user_id: req.user.id, downtime_id: r.insertId, feeding_type: defaultFeed || feeding_type || null });
    broadcastNtfyAlert(`**${ch.name} (${ch.id})** submitted a new downtime action:\n\n> *${title}*`, { title: 'Downtime Submitted', tags: 'hourglass_flowing_sand', priority: 'default' });
    reply.send({ downtime: rows[0] });
  });

  fastify.get('/api/admin/downtimes', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    const [rows] = await pool.query(
      `SELECT d.*, c.user_id, c.name AS char_name, c.clan, u.display_name AS player_name, u.email,
              ${RESOLVER_NAME_SQL} AS resolved_by_name,
              (u.avatar_url IS NOT NULL OR u.avatar_url_thumb IS NOT NULL) AS has_avatar
     FROM downtimes d
     JOIN characters c ON c.id=d.character_id
     JOIN users u ON u.id=c.user_id
     LEFT JOIN users res ON res.id=d.resolved_by
     ORDER BY d.created_at DESC`
    );
    const [adminRows] = await pool.query(
      `SELECT id, 
              CASE 
                WHEN id = 3 OR LOWER(TRIM(display_name)) = 'admin' THEN 'Mike'
                WHEN id = 5 OR LOWER(TRIM(display_name)) = 'st kikos' THEN 'Kikos'
                ELSE display_name 
              END AS display_name
       FROM users 
       WHERE role = 'admin' 
       ORDER BY display_name ASC`
    );
    rows.forEach(r => {
      r.resolution_images = formatResolutionImages(r);
    });
    log.adm('Admin downtimes list', { count: rows.length });
    reply.send({ downtimes: rows, admins: adminRows });
  });

  // POST /api/admin/downtimes/upload-image: Upload image via Mike's PHP image service
  fastify.post('/api/admin/downtimes/upload-image', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      if (!imageClient || typeof imageClient.uploadImage !== 'function') {
        log.err('Image client not configured for downtime upload');
        return reply.status(500).send({ error: 'Image service not configured' });
      }

      const file = await req.file();
      if (!file) return reply.status(400).send({ error: 'File is required' });
      if (!(file.mimetype || '').startsWith('image/')) {
        return reply.status(400).send({ error: 'Only image files can be attached' });
      }

      const rawBuffer = await file.toBuffer();
      if (file.file?.truncated || rawBuffer.length > 20 * 1024 * 1024) {
        return reply.status(400).send({ error: 'Image too large (max 20MB)' });
      }

      let buffer = rawBuffer;
      let ext = (file.filename || '').split('.').pop().toLowerCase().replace(/[^a-z0-9]/g, '') || 'jpg';

      if (sharp) {
        try {
          await sharp(rawBuffer).metadata();
        } catch {
          return reply.status(400).send({ error: 'File is not a valid image' });
        }
      }

      const uploadFilename = `downtime_resolution_${Date.now()}.${ext}`;
      const result = await imageClient.uploadImage(buffer, uploadFilename);
      if (!result?.success) {
        throw new Error(result?.error || 'CDN upload failed');
      }

      const originalName = (file.filename || `resolution_${Date.now()}.${ext}`).trim();
      log.adm('Downtime resolution image uploaded', { admin_id: req.user.id, url: result.url, filename: originalName });
      reply.send({
        success: true,
        url: result.url,
        name: originalName,
      });
    } catch (e) {
      log.err('Downtime resolution image upload failed', { message: e.message });
      reply.status(500).send({ error: e.message || 'Failed to upload image' });
    }
  });

  fastify.patch('/api/admin/downtimes/:id', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    const {
      status,
      gm_notes,
      gm_resolution,
      scene_id,
      scene_title,
      resolved_by,
      resolved_collab,
      resolution_image_url,
      resolution_image_name,
      resolution_images,
    } = req.body;
    const allowed = [
      'submitted',
      'approved',
      'Approved: Kikos',
      'Approved: Mike',
      'rejected',
      'resolved',
      'Needs a Scene',
      'Resolved in scene'
    ];
    let normalizedStatus = status;
    if (status) {
      const match = allowed.find(a => a.toLowerCase() === String(status).trim().toLowerCase());
      if (!match) return reply.status(400).send({ error: 'Bad status' });
      normalizedStatus = match;
    }

    const [[before]] = await pool.query('SELECT * FROM downtimes WHERE id=?', [req.params.id]);
    if (!before) return reply.status(404).send({ error: 'Downtime not found' });

    const fields = [];
    const vals = [];

    if (normalizedStatus) { fields.push('status=?'); vals.push(normalizedStatus); }
    // Sent back to the player for editing: remembered so the edit is allowed past the deadline.
    if (normalizedStatus && normalizedStatus !== before.status) {
      fields.push('reopened_at=?');
      vals.push(normalizedStatus === 'submitted' ? new Date() : null);
    }
    if (typeof gm_notes === 'string') { fields.push('gm_notes=?'); vals.push(gm_notes); }
    if (typeof gm_resolution === 'string') { fields.push('gm_resolution=?'); vals.push(gm_resolution); }
    if (scene_id !== undefined) { fields.push('scene_id=?'); vals.push(scene_id || null); }
    if (scene_title !== undefined) { fields.push('scene_title=?'); vals.push(scene_title || null); }

    if (resolution_images !== undefined) {
      let list = [];
      if (Array.isArray(resolution_images)) {
        list = resolution_images;
      } else if (typeof resolution_images === 'string') {
        try {
          const parsed = JSON.parse(resolution_images);
          if (Array.isArray(parsed)) list = parsed;
        } catch (_) {}
      }
      const jsonStr = list.length > 0 ? JSON.stringify(list) : null;
      fields.push('resolution_images=?');
      vals.push(jsonStr);

      if (resolution_image_url === undefined) {
        fields.push('resolution_image_url=?');
        vals.push(list[0]?.url || null);
      }
      if (resolution_image_name === undefined) {
        fields.push('resolution_image_name=?');
        vals.push(list[0]?.name || null);
      }
    }

    if (resolution_image_url !== undefined) {
      fields.push('resolution_image_url=?');
      vals.push(resolution_image_url || null);
    }
    if (resolution_image_name !== undefined) {
      fields.push('resolution_image_name=?');
      vals.push(resolution_image_name || null);
    }

    // auto-set resolved_at and resolved_by when marking resolved
    const isNowResolved = normalizedStatus && FINAL_STATUSES.includes(normalizedStatus.toLowerCase());
    const wasResolved = FINAL_STATUSES.includes(String(before.status || '').toLowerCase());

    // Mike & Kikos together: resolved_by is Mike, the flag makes the name say both. Any other way
    // of setting the resolver (or reopening) clears it.
    if (resolved_collab && normalizedStatus !== 'submitted') {
      fields.push('resolved_by=?', 'resolved_collab=1');
      vals.push(MIKE_ID);
    } else if (resolved_by !== undefined) {
      fields.push('resolved_by=?', 'resolved_collab=0');
      vals.push(resolved_by || null);
    } else if (isNowResolved && (!wasResolved || (typeof gm_resolution === 'string' && gm_resolution !== before.gm_resolution))) {
      fields.push('resolved_by=?', 'resolved_collab=0');
      vals.push(req.user.id);
    } else if (normalizedStatus === 'submitted') {
      fields.push('resolved_by=?', 'resolved_collab=0');
      vals.push(null);
    }

    if (status === 'resolved' || status === 'Resolved in scene') {
      fields.push('resolved_at=?');
      vals.push(new Date());
    }

    const massReleaseMode = await getSetting('downtime_mass_release_mode', 'false');
    const massReleaseDate = await getSetting('downtime_mass_release_date', null);
    let isMassReleaseActive = false;
    if (massReleaseMode === 'true' && massReleaseDate) {
      const releaseTime = new Date(massReleaseDate).getTime();
      if (!isNaN(releaseTime) && Date.now() < releaseTime) {
        isMassReleaseActive = true;
      }
    }
    if (!isMassReleaseActive) {
      fields.push('is_released=?');
      vals.push(1);
    }

    if (!fields.length) return reply.status(400).send({ error: 'Nothing to update' });

    vals.push(req.params.id);
    await pool.query(`UPDATE downtimes SET ${fields.join(', ')} WHERE id=?`, vals);

    const [rows] = await pool.query(
      `SELECT d.*, ${RESOLVER_NAME_SQL} AS resolved_by_name
       FROM downtimes d
       LEFT JOIN users res ON res.id = d.resolved_by
       WHERE d.id = ?`,
      [req.params.id]
    );
    rows[0].resolution_images = formatResolutionImages(rows[0]);
    log.adm('Downtime updated', { id: req.params.id, admin_id: req.user.id, fields });
    reply.send({ downtime: rows[0] });

    // Player notifications (fire and forget, after the response).
    const after = rows[0];
    const name = actionName(after.title);
    const oldStatus = String(before.status || '').toLowerCase();
    const newStatus = String(after.status || '').toLowerCase();
    try {
      if (newStatus !== oldStatus && newStatus === 'rejected') {
        await notifyOwner(pool, after, 'Downtime action rejected', `"${name}" was rejected. The slot is yours again, so you can write a new action.`);
      } else if (newStatus !== oldStatus && newStatus === 'submitted') {
        await notifyOwner(pool, after, 'Downtime action reopened', `"${name}" was sent back to you. You can edit it now.`);
      } else if (!isMassReleaseActive && (
        (newStatus !== oldStatus && FINAL_STATUSES.includes(newStatus)) ||
        (!before.gm_resolution && after.gm_resolution && newStatus !== 'needs a scene' && newStatus !== 'submitted')
      )) {
        await notifyOwner(pool, after, 'Downtime resolved', `The resolution for "${name}" is ready.`);
      }
      if (after.scene_id && after.scene_id !== before.scene_id) {
        await notifyOwner(pool, after, 'You have a scene', `"${name}" will be played as a scene at the next event. Open Downtimes to see who is in it.`);
      }
    } catch (e) {
      log.warn('Downtime notification failed', { id: req.params.id, message: e.message });
    }
  });

  // Batch scene update endpoint
  fastify.post('/api/admin/downtimes/scenes/batch', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    const { downtime_ids, scene_id, scene_title, status } = req.body || {};
    if (!Array.isArray(downtime_ids) || downtime_ids.length === 0) {
      return reply.status(400).send({ error: 'downtime_ids array required' });
    }

    const fields = [];
    const vals = [];

    if (scene_id !== undefined) {
      fields.push('scene_id=?');
      vals.push(scene_id || null);
    }
    if (scene_title !== undefined) {
      fields.push('scene_title=?');
      vals.push(scene_title || null);
    }
    if (status !== undefined) {
      // Scene batches only move actions between the two scene statuses; anything else goes through PATCH.
      if (!['Needs a Scene', 'Resolved in scene'].includes(status)) {
        return reply.status(400).send({ error: 'Bad status' });
      }
      fields.push('status=?');
      vals.push(status);
      fields.push('reopened_at=NULL');
      if (status === 'Resolved in scene') {
        fields.push('resolved_by=?', 'resolved_collab=0');
        vals.push(req.user.id);
        fields.push('resolved_at=?');
        vals.push(new Date());
      }
    }

    if (!fields.length) return reply.status(400).send({ error: 'Nothing to update' });

    const [beforeRows] = await pool.query('SELECT id, scene_id FROM downtimes WHERE id IN (?)', [downtime_ids]);
    const sceneBefore = new Map(beforeRows.map(r => [r.id, r.scene_id]));
    vals.push(downtime_ids);
    await pool.query(`UPDATE downtimes SET ${fields.join(', ')} WHERE id IN (?)`, vals);

    const [rows] = await pool.query(
      `SELECT d.*, ${RESOLVER_NAME_SQL} AS resolved_by_name
       FROM downtimes d
       LEFT JOIN users res ON res.id = d.resolved_by
       WHERE d.id IN (?)`,
      [downtime_ids]
    );
    log.adm('Downtime scenes batch updated', { count: rows.length, scene_id, scene_title });
    reply.send({ downtimes: rows });

    if (scene_id) {
      for (const r of rows) {
        if (sceneBefore.get(r.id) === r.scene_id) continue;
        notifyOwner(pool, r, 'You have a scene', `"${actionName(r.title)}" will be played as a scene at the next event. Open Downtimes to see who is in it.`)
          .catch(e => log.warn('Scene notification failed', { id: r.id, message: e.message }));
      }
    }
  });

  // GET: public to logged-in users (players need to see dates)
  fastify.get('/api/downtimes/config', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      reply.header('Cache-Control', 'no-store, no-cache, must-revalidate, private');

      const deadline = await getSetting('downtime_deadline', null);
      const opening = await getSetting('downtime_opening', null);
      const projectDeadline = await getSetting('project_deadline', null);
      const activePhase = await getSetting('downtime_active_phase', 'standard'); // <-- NEW
      const massReleaseMode = await getSetting('downtime_mass_release_mode', 'false');
      const massReleaseDate = await getSetting('downtime_mass_release_date', null);

      // "Next Modern Event" comes straight from the admin Calendar's events table, so it can't drift.
      // Event kind lives in the title ("Elysium", "Modern Day Event", "Past Time Event", "Grand Event"); only
      // Past Time events are skipped.
      const [[nextModernEvent]] = await pool.query(
        `SELECT e.id, e.title, e.date, i.name AS elysium_name
           FROM events e
           LEFT JOIN elysium_invitations i ON i.event_id = e.id
          WHERE e.date >= NOW() AND LOWER(e.title) NOT LIKE '%past time%'
          ORDER BY e.date ASC LIMIT 1`
      );

      reply.send({
        downtime_deadline: deadline || null,
        downtime_opening: opening || null,
        project_deadline: projectDeadline || null,
        downtime_active_phase: activePhase, // <-- NEW
        downtime_mass_release_mode: massReleaseMode,
        downtime_mass_release_date: massReleaseDate || null,
        next_modern_event: nextModernEvent || null,
      });
    } catch (e) {
      log.err('Fetch downtime config failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to fetch downtime config' });
    }
  });

  // WRITE (admins): save the dates
  fastify.post('/api/admin/downtimes/config', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const { downtime_deadline, downtime_opening, project_deadline, downtime_active_phase, downtime_mass_release_mode, downtime_mass_release_date } = req.body || {};

      if (downtime_deadline && isNaN(new Date(downtime_deadline).getTime())) {
        return reply.status(400).send({ error: 'Invalid downtime_deadline date' });
      }
      if (downtime_opening && isNaN(new Date(downtime_opening).getTime())) {
        return reply.status(400).send({ error: 'Invalid downtime_opening date' });
      }
      if (project_deadline && isNaN(new Date(project_deadline).getTime())) {
        return reply.status(400).send({ error: 'Invalid project_deadline date' });
      }
      if (downtime_mass_release_date && isNaN(new Date(downtime_mass_release_date).getTime())) {
        return reply.status(400).send({ error: 'Invalid downtime_mass_release_date date' });
      }

      if (typeof downtime_deadline !== 'undefined') await setSetting('downtime_deadline', downtime_deadline || '');
      if (typeof downtime_opening !== 'undefined') await setSetting('downtime_opening', downtime_opening || '');
      if (typeof project_deadline !== 'undefined') await setSetting('project_deadline', project_deadline || '');
      if (typeof downtime_active_phase !== 'undefined') await setSetting('downtime_active_phase', downtime_active_phase || 'standard'); // <-- NEW
      if (typeof downtime_mass_release_mode !== 'undefined') {
        const oldMassReleaseMode = await getSetting('downtime_mass_release_mode', 'false');
        await setSetting('downtime_mass_release_mode', downtime_mass_release_mode ? 'true' : 'false');

        if (oldMassReleaseMode === 'true' && !downtime_mass_release_mode) {
          await releasePendingAndNotify().catch(e => log.warn('Manual release notify failed', { message: e.message }));
          const hasNotified = await getSetting('downtime_mass_release_notified', 'false');
          if (hasNotified === 'false') {
            broadcastNtfyAlert('Downtime Resolutions have been released manually to all players!', {
              title: '🦇 Downtimes Released',
              tags: 'loudspeaker,vampire',
              priority: 'default'
            }).catch(() => { });
            await setSetting('downtime_mass_release_notified', 'true');
            await broadcastMassDowntimeDiscordAnnouncement().catch(e => log.warn('Manual release discord announcement failed', { message: e.message }));
          }
        } else if (oldMassReleaseMode !== 'true' && downtime_mass_release_mode) {
          let start = null;
          try {
            const cycleInfo = await resolveCurrentFeedingCycle();
            if (cycleInfo?.cycleStart) start = cycleInfo.cycleStart;
          } catch (_) {}
          if (!start) {
            const op = await getSetting('downtime_opening', null);
            if (op) start = new Date(op);
          }
          if (start) {
            await pool.query(
              'UPDATE downtimes SET is_released = 0 WHERE created_at >= ? AND is_read = 0 AND title NOT LIKE "[PROJECT]%"',
              [start]
            ).catch(() => {});
          }
        }
      }
      if (typeof downtime_mass_release_date !== 'undefined') {
        await setSetting('downtime_mass_release_date', downtime_mass_release_date || '');
        await setSetting('downtime_mass_release_notified', 'false');
      }

      // The Calendar is the source of truth: mirror changed live dates onto the active cycle.
      await syncSettingsToActiveCycle({ downtime_opening, downtime_deadline, downtime_mass_release_date });

      const deadline = await getSetting('downtime_deadline', null);
      const opening = await getSetting('downtime_opening', null);
      const projDeadline = await getSetting('project_deadline', null);
      const phase = await getSetting('downtime_active_phase', 'standard'); // <-- NEW
      const massReleaseMode = await getSetting('downtime_mass_release_mode', 'false');
      const massReleaseDate = await getSetting('downtime_mass_release_date', null);

      reply.send({
        ok: true,
        downtime_deadline: deadline || null,
        downtime_opening: opening || null,
        project_deadline: projDeadline || null,
        downtime_active_phase: phase, // <-- NEW
        downtime_mass_release_mode: massReleaseMode,
        downtime_mass_release_date: massReleaseDate || null
      });
    } catch (e) {
      log.err('Update downtime config failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to update downtime config' });
    }
  });

  // Admin: Instant Mass Downtime Release Now
  fastify.post('/api/admin/downtimes/release-now', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const now = new Date();
      const pad = (n) => String(n).padStart(2, '0');
      const nowLocal = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}T${pad(now.getHours())}:${pad(now.getMinutes())}`;

      // Release every held downtime action and send push notifications to affected players
      const affectedPlayerCount = await releasePendingAndNotify().catch(e => {
        log.warn('Release now player notify failed', { message: e.message });
        return 0;
      });

      // Ensure all unreleased rows are marked is_released = 1
      const [updateResult] = await pool.query('UPDATE downtimes SET is_released = 1 WHERE is_released = 0');
      const totalReleasedRows = (updateResult?.affectedRows || 0) + affectedPlayerCount;

      // Update release date and mark notified to prevent duplicate cron notifications
      await setSetting('downtime_mass_release_date', nowLocal);
      await setSetting('downtime_mass_release_notified', 'true');
      await syncSettingsToActiveCycle({ downtime_mass_release_date: nowLocal });

      // Ntfy push alert
      if (typeof broadcastNtfyAlert === 'function') {
        try {
          const alertResult = broadcastNtfyAlert('Downtime Resolutions have been released to all players!', {
            title: '🦇 Downtimes Released',
            tags: 'loudspeaker,vampire',
            priority: 'high'
          });
          if (alertResult && typeof alertResult.catch === 'function') {
            alertResult.catch(() => {});
          }
        } catch (_) {}
      }

      // Discord announcement broadcast
      let discordBroadcastSent = false;
      try {
        discordBroadcastSent = await broadcastMassDowntimeDiscordAnnouncement();
      } catch (err) {
        log.warn('Release now discord announcement failed', { message: err.message });
      }

      log.adm('Manual mass release now triggered', {
        admin_id: req.user.id,
        affectedPlayers: affectedPlayerCount,
        totalReleasedRows,
        discordBroadcastSent,
        releaseDate: nowLocal
      });

      const massReleaseMode = await getSetting('downtime_mass_release_mode', 'false');

      reply.send({
        ok: true,
        message: 'All downtimes released successfully',
        releasedCount: affectedPlayerCount,
        discordSent: Boolean(discordBroadcastSent),
        downtime_mass_release_date: nowLocal,
        downtime_mass_release_mode: massReleaseMode === 'true'
      });
    } catch (e) {
      log.err('Manual mass release now failed', { message: e.message, stack: e.stack });
      reply.status(500).send({ error: 'Failed to release downtimes' });
    }
  });

  // Admin: Clean Resolved/Rejected Downtimes
  fastify.delete('/api/admin/downtimes/resolved', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const [result] = await pool.query("DELETE FROM downtimes WHERE status IN ('resolved', 'rejected')");
      log.adm('Cleaned resolved downtimes', { admin_id: req.user.id, affectedRows: result.affectedRows });
      reply.send({ success: true, count: result.affectedRows });
    } catch (e) {
      log.err('Failed to clean downtimes', { error: e.message });
      reply.status(500).send({ success: false, error: 'Internal Server Error' });
    }
  });

  // GET /api/admin/downtimes/cycles: Retrieve multiple downtime operation cycles
  fastify.get('/api/admin/downtimes/cycles', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const cycles = withDefaultDates(await readCycles());
      reply.send({ cycles });
    } catch (e) {
      log.err('Fetch downtime cycles failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to fetch downtime cycles' });
    }
  });

  // GET /api/admin/downtimes/last-cycle-submitters: characters that submitted a
  // (non-rejected) downtime in the most recently *closed* cycle. Session XP is
  // granted after that cycle is resolved, so the still-open cycle is skipped.
  fastify.get('/api/admin/downtimes/last-cycle-submitters', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      let cycles = [];
      try { cycles = JSON.parse(await getSetting('downtime_cycles_schedule', '[]')); } catch (_) { }
      const todayStr = new Date().toISOString().split('T')[0];
      const last = (Array.isArray(cycles) ? cycles : [])
        .filter(c => c && c.opening_date && c.closing_date && c.closing_date < todayStr)
        .sort((a, b) => b.closing_date.localeCompare(a.closing_date))[0];
      if (!last) return reply.send({ cycle: null, character_ids: [] });

      const [rows] = await pool.query(
        `SELECT DISTINCT character_id FROM downtimes
         WHERE status <> 'rejected' AND created_at >= ? AND created_at <= ?`,
        [new Date(last.opening_date + 'T00:00:00'), new Date(last.closing_date + 'T23:59:59')]
      );
      reply.send({
        cycle: { id: last.id, title: last.title || null, opening_date: last.opening_date, closing_date: last.closing_date },
        character_ids: rows.map(r => r.character_id),
      });
    } catch (e) {
      log.err('Fetch last-cycle downtime submitters failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to fetch downtime submitters' });
    }
  });

  // POST /api/admin/downtimes/cycles: Save multiple downtime operation cycles
  fastify.post('/api/admin/downtimes/cycles', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const { cycles } = req.body || {};
      // Which cycle is live is decided from the stored list before this edit (its dates may be what changed).
      const previous = await readCycles();
      // Generated ids are renumbered onto stable cycle_N ids; new cycles get concrete release/ghoul dates.
      const { cycles: stable, renames } = withStableIds(Array.isArray(cycles) ? cycles : [], previous);
      let validCycles = withDefaultDates(stable);
      const activeCycleId = renames[req.body?.activeCycleId] || req.body?.activeCycleId;
      const liveIdx = await findActiveIndex(previous);
      const liveId = liveIdx >= 0 ? previous[liveIdx].id : null;
      await setSetting('downtime_cycles_schedule', JSON.stringify(validCycles));

      const targetId = activeCycleId || (validCycles.some(c => String(c.id) === String(liveId)) ? liveId : null);
      // The live cycle's (possibly edited) dates flow into the settings the rest of the app reads.
      if (targetId) validCycles = await applyActiveCycle(validCycles, targetId);
      reply.send({ ok: true, cycles: validCycles });
    } catch (e) {
      log.err('Save downtime cycles failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to save downtime cycles' });
    }
  });

  // GET /api/admin/downtimes/owing-players: characters that have submitted fewer than 3
  // non-rejected downtimes in the specified or current/latest cycle.
  fastify.get('/api/admin/downtimes/owing-players', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const { cycle_id } = req.query || {};
      const cycles = await readCycles();
      const todayStr = dateOnly(new Date());

      // Available cycles for the admin to choose from
      const availableCycles = (Array.isArray(cycles) ? cycles : [])
        .filter(c => c && c.id && c.opening_date && c.closing_date)
        .map(c => ({
          id: c.id,
          title: c.title || null,
          opening_date: c.opening_date,
          closing_date: c.closing_date,
          status: c.status || (c.closing_date < todayStr ? 'closed' : 'active'),
          is_closed: c.closing_date < todayStr
        }));

      // Pick target cycle: either requested cycle_id, or latest cycle whose opening_date <= todayStr
      let targetCycle = null;
      if (cycle_id) {
        targetCycle = availableCycles.find(c => String(c.id) === String(cycle_id)) || null;
      }
      if (!targetCycle) {
        const opened = availableCycles
          .filter(c => c.opening_date <= todayStr)
          .sort((a, b) => (b.closing_date || '').localeCompare(a.closing_date || ''));
        targetCycle = opened[0] || availableCycles[0] || null;
      }

      let from = null;
      let to = null;
      let isClosed = false;

      if (targetCycle) {
        from = new Date(targetCycle.opening_date + 'T00:00:00');
        to = new Date(targetCycle.closing_date + 'T23:59:59');
        isClosed = Boolean(targetCycle.closing_date < todayStr);
      } else {
        const openingStr = await getSetting('downtime_opening', null);
        const deadlineStr = await getSetting('downtime_deadline', null);
        if (openingStr) from = new Date(openingStr);
        if (deadlineStr) {
          to = new Date(deadlineStr + 'T23:59:59');
          isClosed = deadlineStr < todayStr;
        }
        if (!from) from = startOfMonth();
        if (!to) to = endOfMonth();
      }

      const cycleNum = parseInt(String(targetCycle?.id || '').replace(/\D/g, ''), 10);
      const targetCycleIndex = !isNaN(cycleNum) && cycleNum > 0 ? cycleNum : 0;

      const [rows] = await pool.query(
        `SELECT 
           c.id AS character_id, 
           c.name AS character_name, 
           c.clan, 
           c.sheet, 
           c.user_id,
           u.display_name AS player_name, 
           u.email,
           COALESCE(dt.submitted_count, 0) AS submitted_count,
           COALESCE(f.has_fed, 0) AS has_fed
         FROM characters c
         JOIN users u ON c.user_id = u.id
         LEFT JOIN (
           SELECT character_id, COUNT(*) AS submitted_count
           FROM downtimes
           WHERE status <> 'rejected'
             AND created_at >= ? AND created_at <= ?
           GROUP BY character_id
         ) dt ON dt.character_id = c.id
         LEFT JOIN (
           SELECT character_id, 1 AS has_fed
           FROM feedings
           WHERE cycle_index = ? AND status = 'resolved'
           GROUP BY character_id
         ) f ON f.character_id = c.id
         WHERE COALESCE(c.is_ex, 0) = 0 
           AND COALESCE(c.is_deceased, 0) = 0
           AND COALESCE(c.is_hidden, 0) = 0
           AND COALESCE(c.is_left, 0) = 0
           AND COALESCE(dt.submitted_count, 0) < 3
         ORDER BY c.name ASC`,
        [from, to, targetCycleIndex]
      );

      const owingCharacters = rows.map(r => {
        let predatorType = null;
        if (r.sheet) {
          try {
            const parsed = parseSheet(r.sheet);
            predatorType = parsed?.predator_type || parsed?.predatorType || null;
          } catch (_) { }
        }
        const defaultFeeding = feedingFromPredator(predatorType);
        const submitted = Number(r.submitted_count) || 0;
        return {
          character_id: r.character_id,
          character_name: r.character_name,
          clan: r.clan,
          player_name: r.player_name || null,
          email: r.email,
          user_id: r.user_id,
          predator_type: predatorType,
          default_feeding_type: defaultFeeding,
          submitted_count: submitted,
          owed_count: Math.max(0, 3 - submitted),
          has_fed: Boolean(r.has_fed)
        };
      });

      reply.send({
        cycle: targetCycle,
        is_closed: isClosed,
        available_cycles: availableCycles,
        owing_characters: owingCharacters
      });
    } catch (e) {
      log.err('Fetch owing downtime characters failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to fetch characters owing downtimes' });
    }
  });

  // POST /api/admin/downtimes/force-submit: Admin-entered late downtime for a player who forgot.
  // When target cycle is closed, backdates created_at to the closing date so it attaches to that cycle.
  fastify.post('/api/admin/downtimes/force-submit', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const {
        character_id,
        title,
        body,
        feeding_type,
        status,
        cycle_id,
        is_project
      } = req.body || {};

      if (!character_id) {
        return reply.status(400).send({ error: 'Character is required' });
      }
      if (!title || !String(title).trim()) {
        return reply.status(400).send({ error: 'Title is required' });
      }
      if (!body || !String(body).trim()) {
        return reply.status(400).send({ error: 'Body is required' });
      }

      const [[ch]] = await pool.query('SELECT * FROM characters WHERE id = ?', [character_id]);
      if (!ch) {
        return reply.status(404).send({ error: 'Character not found' });
      }

      const cycles = await readCycles();
      const todayStr = dateOnly(new Date());

      let targetCycle = null;
      if (cycle_id) {
        targetCycle = (Array.isArray(cycles) ? cycles : []).find(c => String(c.id) === String(cycle_id)) || null;
      }
      if (!targetCycle) {
        const opened = (Array.isArray(cycles) ? cycles : [])
          .filter(c => c && c.opening_date && c.opening_date <= todayStr)
          .sort((a, b) => (b.closing_date || '').localeCompare(a.closing_date || ''));
        targetCycle = opened[0] || null;
      }

      let createdAt = new Date();
      let wasBackdated = false;

      if (targetCycle && targetCycle.closing_date) {
        if (targetCycle.closing_date < todayStr) {
          // Cycle is closed: backdate to the closing date evening so it falls inside the cycle window
          createdAt = new Date(targetCycle.closing_date + 'T20:00:00');
          wasBackdated = true;
        }
      }

      let defaultFeed = feeding_type ? String(feeding_type).trim() : null;
      if (!defaultFeed) {
        let pred = null;
        if (ch.sheet) {
          const parsed = parseSheet(ch.sheet);
          pred = parsed?.predator_type || parsed?.predatorType || null;
        }
        defaultFeed = feedingFromPredator(pred);
      }

      let finalTitle = String(title).trim();
      if (is_project && !finalTitle.startsWith('[PROJECT]')) {
        finalTitle = `[PROJECT] ${finalTitle}`;
      }

      const allowedStatuses = [
        'submitted',
        'approved',
        'Approved: Kikos',
        'Approved: Mike',
        'rejected',
        'resolved',
        'Needs a Scene',
        'Resolved in scene'
      ];
      let finalStatus = 'submitted';
      if (status) {
        const match = allowedStatuses.find(a => a.toLowerCase() === String(status).trim().toLowerCase());
        if (match) finalStatus = match;
      }

      const isResolved = finalStatus === 'resolved' || finalStatus === 'Resolved in scene';
      const [insertRes] = await pool.query(
        'INSERT INTO downtimes (character_id, title, feeding_type, body, status, resolved_by, resolved_at, is_read, is_released, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 1, ?)',
        [ch.id, finalTitle, defaultFeed || null, String(body).trim(), finalStatus, isResolved ? req.user.id : null, isResolved ? createdAt : null, createdAt]
      );

      const [[createdDt]] = await pool.query(
        `SELECT d.*, ${RESOLVER_NAME_SQL} AS resolved_by_name
         FROM downtimes d
         LEFT JOIN users res ON res.id = d.resolved_by
         WHERE d.id = ?`,
        [insertRes.insertId]
      );

      log.adm('Admin recorded late downtime', {
        admin_id: req.user.id,
        downtime_id: insertRes.insertId,
        character_id: ch.id,
        character_name: ch.name,
        target_cycle: targetCycle?.id || null,
        backdated: wasBackdated,
        created_at: createdAt
      });

      reply.send({
        success: true,
        downtime: createdDt,
        backdated: wasBackdated,
        target_cycle: targetCycle || null
      });
    } catch (e) {
      log.err('Force submit downtime failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to record late downtime' });
    }
  });
};

