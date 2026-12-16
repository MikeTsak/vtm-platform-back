// routes/adminMisc.js
//
// Smaller Storyteller tools that do not warrant a module of their own:
// events, broadcasts, timelines, domain problems, the blood web, audit logs.

const { getSetting, setSetting } = require('../utils/settings');
const { parseSheet } = require('../utils/sheet');
const { withSheetLock } = require('../utils/sheetLock');
const { clampBloodPotency } = require('../utils/bloodPotencyLimits');
const { recordVersion } = require('../services/elysiumHistory');

module.exports = async function (fastify, opts) {
  const { pool, log, authRequired, requireAdmin, sendPushNotification, broadcastNtfyAlert } = opts;

  fastify.get('/api/admin/events', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      // Elysium name / publish state come from the Keeper's invitation (routes/elysium.js).
      const [events] = await pool.query(
        `SELECT e.*, i.name AS elysium_name, i.published_at AS invitation_published_at, i.discord_posted_at
           FROM events e LEFT JOIN elysium_invitations i ON i.event_id = e.id
          ORDER BY e.date ASC`
      );
      reply.send({ events });
    } catch (e) {
      log.err('Admin events fetch failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to fetch events' });
    }
  });

  fastify.post('/api/admin/events', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const { title, date_string, description, is_elysium } = req.body;
      const elysium = is_elysium !== undefined ? !!is_elysium : /modern|elysium/i.test(title || '');
      const [ins] = await pool.query('INSERT INTO events (title, date, description, is_elysium) VALUES (?, ?, ?, ?)', [title, new Date(date_string), description || null, elysium ? 1 : 0]);
      await require('../services/tickets').ensureDraft(pool, ins.insertId); // draft ticket page, unpublished
      reply.send({ ok: true });
    } catch (e) {
      log.err('Admin events create failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to create event' });
    }
  });

  fastify.patch('/api/admin/events/:id', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const { title, date_string, description, is_elysium, elysium_name } = req.body;
      const updates = [];
      const values = [];
      if (title !== undefined) {
        updates.push('title = ?');
        values.push(title);
      }
      if (date_string !== undefined) {
        updates.push('date = ?');
        values.push(new Date(date_string));
      }
      if (description !== undefined) {
        updates.push('description = ?');
        values.push(description || null);
      }
      if (is_elysium !== undefined) {
        updates.push('is_elysium = ?');
        values.push(is_elysium ? 1 : 0);
      }
      // Same column the Keeper edits, so Calendar and Court Actions stay in step.
      if (elysium_name !== undefined) {
        const name = String(elysium_name || '').trim().slice(0, 160) || null;
        await pool.query(
          'INSERT INTO elysium_invitations (event_id, name, updated_by) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE name = VALUES(name), updated_by = VALUES(updated_by)',
          [req.params.id, name, req.user.id]
        );
        await recordVersion(Number(req.params.id), 'calendar_rename', req.user.id, 'Storyteller');
      }
      if (updates.length === 0) return reply.send({ ok: true });
      values.push(req.params.id);
      await pool.query(`UPDATE events SET ${updates.join(', ')} WHERE id = ?`, values);
      reply.send({ ok: true });
    } catch (e) {
      log.err('Admin events patch failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to update event' });
    }
  });

  fastify.delete('/api/admin/events/:id', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      await pool.query('DELETE FROM events WHERE id=?', [req.params.id]);
      reply.send({ ok: true });
    } catch (e) {
      log.err('Admin events delete failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to delete event' });
    }
  });

  fastify.get('/api/admin/events/rsvp', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const raw = await getSetting('event_rsvp_config', null);
      let config = null;
      if (raw) {
        try { config = JSON.parse(raw); } catch (_) {}
      }
      const [chars] = await pool.query(
        'SELECT c.id, c.name, c.clan, u.display_name FROM characters c JOIN users u ON c.user_id = u.id WHERE c.is_ex = 0 AND c.is_deceased = 0 ORDER BY c.name ASC LIMIT 100'
      );
      reply.send({ config, roster: chars });
    } catch (e) {
      log.err('Admin events rsvp fetch failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to fetch rsvp configuration' });
    }
  });

  fastify.post('/api/admin/events/rsvp', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const config = req.body;
      await setSetting('event_rsvp_config', JSON.stringify(config));
      reply.send({ ok: true });
    } catch (e) {
      log.err('Admin events rsvp save failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to save rsvp configuration' });
    }
  });

  fastify.post('/api/admin/broadcast', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const { title, body } = req.body;
      const [users] = await pool.query('SELECT id FROM users WHERE archived_character_id IS NULL');
      let sent = 0;
      for (const u of users) {
        await sendPushNotification(u.id, title, body, {}, 'system');
        sent++;
      }
      log.adm('Global Broadcast Sent', { admin_id: req.user.id, title });
      reply.send({ ok: true, sent_count: sent });
    } catch (e) {
      log.err('Admin broadcast failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to send broadcast' });
    }
  });

  fastify.get('/api/admin/timeline/:charId', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const charId = parseInt(req.params.charId, 10);
      const [char] = await pool.query('SELECT name, created_at FROM characters WHERE id=?', [charId]);
      if (!char.length) return reply.status(404).send({ error: 'Character not found' });
      const cname = char[0].name;

      const [xp] = await pool.query('SELECT id, cost, action, target, created_at FROM xp_log WHERE character_id=? ORDER BY created_at DESC LIMIT 500', [charId]);
      const [dice] = await pool.query('SELECT id, pool, successes, hunger, sides, note, created_at FROM dice_rolls WHERE character_id=? ORDER BY created_at DESC LIMIT 500', [charId]);
      const [boons] = await pool.query('SELECT id, from_name, to_name, level, description as details, created_at FROM boons WHERE from_name=? OR to_name=? ORDER BY created_at DESC LIMIT 500', [cname, cname]);
      const [downtimes] = await pool.query('SELECT id, title, status, created_at FROM downtimes WHERE character_id=? ORDER BY created_at DESC LIMIT 500', [charId]);

      const timeline = [];
      timeline.push({ type: 'creation', id: 'creation', timestamp: char[0].created_at, title: 'Character Created', body: 'This character was created in the system.' });
      xp.forEach(x => timeline.push({ type: 'xp', id: x.id, timestamp: x.created_at, delta: -x.cost, reason: `${x.action} ${x.target ? `(${x.target})` : ''}`.trim() }));
      dice.forEach(d => timeline.push({ type: 'dice', id: d.id, timestamp: d.created_at, pool: d.pool, successes: d.successes, hunger: d.hunger, sides: d.sides, note: d.note }));
      downtimes.forEach(dt => timeline.push({ type: 'downtime', id: dt.id, timestamp: dt.created_at, title: dt.title, status: dt.status }));
      boons.forEach(b => {
        const is_debtor = b.from_name === cname;
        timeline.push({ type: 'boon', id: b.id, timestamp: b.created_at, is_debtor, boon_type: b.level, other_name: is_debtor ? b.to_name : b.from_name, details: b.details });
      });

      timeline.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
      reply.send({ timeline });
    } catch (e) {
      log.err('Admin timeline failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to fetch timeline' });
    }
  });

  fastify.get('/api/admin/domains-advanced', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const [domains] = await pool.query('SELECT division as id, owner_name as name, color, safety_rating FROM domain_claims ORDER BY division ASC');
      const [problems] = await pool.query('SELECT * FROM domain_problems ORDER BY created_at DESC');
      reply.send({ domains, problems });
    } catch (e) {
      console.error('Error fetching advanced domains:', e);
      broadcastNtfyAlert(`API Crash in /api/admin/domains-advanced:\n\n${e.message}`, { title: '🚨 API Error', tags: 'rotating_light,x', priority: 'high', requiresSubscription: 'errors' }).catch(() => { });
      reply.status(500).send({ error: 'Failed to fetch advanced domains', details: e.message, stack: e.stack });
    }
  });

  fastify.post('/api/admin/domains/draw-problems', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const [domains] = await pool.query('SELECT division as id FROM domain_claims');
      if (domains.length === 0) return reply.status(400).send({ error: 'No domains exist' });

      const shuffled = domains.sort(() => 0.5 - Math.random());
      const selected = shuffled.slice(0, 3);
      const problemList = [
        // Human / General Problems (-1)
        { text: 'MAT (Riot Police) clash with violent protestors in the streets', penalty: 1 },
        { text: 'Public transport strike causes gridlock and increased police presence', penalty: 1 },
        { text: 'Massive tourist influx floods the night streets, disrupting feeding', penalty: 1 },
        { text: 'New cartel moving highly dangerous synthetic drugs in local clubs', penalty: 1 },
        { text: 'Severe summer heatwave forces mortals to stay out late into the night', penalty: 1 },
        { text: 'Unexpected blackout leaves entire blocks in darkness and panic', penalty: 1 },
        { text: 'Sudden police sweep and checkpoints set up in the area', penalty: 1 },
        { text: 'Major traffic accident blocks key escape routes', penalty: 1 },
        { text: 'Far-right extremist group marching in the streets at night', penalty: 1 },
        { text: 'Organized crime turf war results in public shootings', penalty: 1 },
        { text: 'Large illegal rave draws noise complaints and heavy police attention', penalty: 1 },
        { text: 'Health inspectors cracking down heavily on local night establishments', penalty: 1 },
        { text: 'Sudden influx of homeless camps drawing unwanted municipal sweeps', penalty: 1 },
        { text: 'Flash floods from sudden storm paralyze local infrastructure', penalty: 1 },
        { text: 'Internet/Cellular blackout in the area causes localized panic', penalty: 1 },

        // Occult / Vampire / Supernatural Problems (-2 to -4)
        { text: 'Second Inquisition (Entity) surveillance van spotted monitoring the area', penalty: 3 },
        { text: 'Lupine pack hunting aggressively in the area', penalty: 3 },
        { text: 'Masquerade Breach: Blurry cellphone footage circulating on Greek TikTok', penalty: 3 },
        { text: 'Sabbat infiltrators rumored to be testing the area defenses', penalty: 2 },
        { text: 'Severe Blood Shortage: Local blood banks heavily guarded and mortals staying indoors', penalty: 2 },
        { text: 'Unsanctioned Embrace discovered running wild and terrified', penalty: 2 },
        { text: 'Rogue Ghoul causing a violent scene in a public venue', penalty: 1 },
        { text: 'Hecata necromancers performing highly visible rituals', penalty: 2 },
        { text: 'SI Strike Team heavily armed and raiding a suspected Haven', penalty: 4 },
        { text: 'Tainted Blood: A local mortal drug is making feeding extremely dangerous', penalty: 2 },
        { text: 'Thin-Blood alchemists causing chemical explosions and drawing police', penalty: 2 },
        { text: 'Strange occult graffiti appearing, causing mortal hysteria', penalty: 1 },
        { text: 'A rogue Wraith poltergeist is terrifying locals and making the evening news', penalty: 2 },
        { text: 'Unexplained mortal disappearances attract persistent investigative journalists', penalty: 2 },
        { text: 'Someone is distributing pamphlets exposing local Kindred identities', penalty: 3 },
        { text: 'Feral Gargoyle sighted roosting on a local church', penalty: 2 },
        { text: 'Blood cult of mortals discovered worshipping a mysterious master', penalty: 2 }
      ];

      for (const dom of selected) {
        const prob = problemList[Math.floor(Math.random() * problemList.length)];

        const [[{ unresolvedCount }]] = await pool.query('SELECT COUNT(*) as unresolvedCount FROM domain_problems WHERE domain_id=? AND resolved=0', [dom.id]);
        const totalPenalty = prob.penalty + Number(unresolvedCount);

        await pool.query('INSERT INTO domain_problems (domain_id, problem_text, created_by) VALUES (?, ?, ?)', [dom.id, prob.text, req.user.id]);
        await pool.query('UPDATE domain_claims SET safety_rating = GREATEST(safety_rating - ?, 0) WHERE division=?', [totalPenalty, dom.id]);
      }

      await pool.query('INSERT INTO admin_audit_logs (admin_id, action, details) VALUES (?, ?, ?)', [req.user.id, 'DRAW_DOMAIN_PROBLEMS', `Drew monthly problems for ${selected.length} domains.`]);
      reply.send({ ok: true });
    } catch (e) {
      reply.status(500).send({ error: 'Failed to draw problems' });
    }
  });

  fastify.post('/api/admin/domains/custom-problem', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const { domain_id, problem_text } = req.body;
      const [[{ unresolvedCount }]] = await pool.query('SELECT COUNT(*) as unresolvedCount FROM domain_problems WHERE domain_id=? AND resolved=0', [domain_id]);
      const penalty = 2 + Number(unresolvedCount);

      await pool.query('INSERT INTO domain_problems (domain_id, problem_text, is_custom, created_by) VALUES (?, ?, 1, ?)', [domain_id, problem_text, req.user.id]);
      await pool.query('UPDATE domain_claims SET safety_rating = GREATEST(safety_rating - ?, 0) WHERE division=?', [penalty, domain_id]);
      reply.send({ ok: true });
    } catch (e) {
      reply.status(500).send({ error: 'Failed to add custom problem' });
    }
  });

  fastify.patch('/api/admin/domains/resolve-problem/:id', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      await pool.query('UPDATE domain_problems SET resolved = 1, resolved_by = ?, resolved_at = NOW() WHERE id=?', [req.user.id, req.params.id]);
      reply.send({ ok: true });
    } catch (e) {
      reply.status(500).send({ error: 'Failed to resolve problem' });
    }
  });

  fastify.get('/api/admin/blood-web', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const [chars] = await pool.query('SELECT c.id, c.name, c.sheet, u.display_name FROM characters c JOIN users u ON c.user_id = u.id WHERE c.is_ex = 0 AND c.is_deceased = 0');
      const web = chars.map(c => {
        const sheet = parseSheet(c.sheet);
        return { id: c.id, name: c.name, player: c.display_name, hunger: Number(sheet.hunger) || 0, bloodPotency: Number(sheet.blood_potency ?? sheet.bloodPotency) || 0 };
      });
      reply.send({ web });
    } catch (e) {
      reply.status(500).send({ error: 'Failed to fetch blood web' });
    }
  });

  fastify.post('/api/admin/blood-web/update', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const { id, hunger, bloodPotency } = req.body;
      let nextSheetJson;
      const r = await withSheetLock(pool, id, (sheet) => {
        if (hunger !== undefined) sheet.hunger = Math.max(0, Math.min(5, Number(hunger)));
        // blood_potency is the key the sheet reads; keep the legacy camelCase copy in sync (same as liveSessions.js).
        if (bloodPotency !== undefined) sheet.blood_potency = sheet.bloodPotency = clampBloodPotency(bloodPotency, sheet.generation);
        nextSheetJson = JSON.stringify(sheet);
        return {};
      });
      if (r.notFound) return reply.status(404).send({ error: 'Character not found' });
      try {
        await pool.query(
          'INSERT INTO character_sheet_versions (character_id, editor_id, sheet, change_summary) VALUES (?, ?, ?, ?)',
          [id, req.user.id, nextSheetJson, 'Blood web update (hunger/blood potency)']
        );
      } catch (err) {
        // Non-fatal if table not present in partial test setups
      }
      reply.send({ ok: true });
    } catch (e) {
      reply.status(500).send({ error: 'Failed to update character' });
    }
  });

  fastify.post('/api/admin/masquerade-threat', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const { level } = req.body;
      await pool.query('INSERT INTO app_settings (setting_key, setting_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE setting_value=?', ['masquerade_threat_level', String(level), String(level)]);
      await pool.query('INSERT INTO admin_audit_logs (admin_id, action, details) VALUES (?, ?, ?)', [req.user.id, 'SET_MASQUERADE_THREAT', `Threat level set to ${level}`]);
      reply.send({ ok: true });
    } catch (e) {
      reply.status(500).send({ error: 'Failed to update threat level' });
    }
  });

  fastify.get('/api/admin/coteries', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const [coteries] = await pool.query('SELECT * FROM coteries');
      // Joins on the recorded character_id rather than user_id: the old join
      // duplicated rows (and picked an arbitrary name) for any user holding
      // more than one character, and dropped members whose character was gone.
      const [members] = await pool.query(
        `SELECT cm.*, COALESCE(c.name, cm.display_name) AS char_name, c.clan
         FROM coterie_members cm
         LEFT JOIN characters c ON c.id = cm.character_id`
      );
      reply.send({ coteries, members });
    } catch (e) {
      reply.status(500).send({ error: 'Failed to fetch coteries' });
    }
  });

  fastify.get('/api/admin/audit-logs', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const [logs] = await pool.query('SELECT a.*, u.display_name as admin_name FROM admin_audit_logs a LEFT JOIN users u ON a.admin_id = u.id ORDER BY a.created_at DESC LIMIT 500');
      reply.send({ logs });
    } catch (e) {
      reply.status(500).send({ error: 'Failed to fetch audit logs' });
    }
  });
};
