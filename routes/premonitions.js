// routes/premonitions.js
//
// Malkavian premonitions: Storyteller authoring and delivery, player inbox,
// and the attached media.
const { getSetting } = require('../utils/settings');
const { sendDiscordDM } = require('../services/discord');
const { isVideoUrl, resolveMediaUrl } = require('../services/news');
const { isAdmin } = require('../services/guards');
const { getAppBase } = require('../utils/appBase');
const { hasNonEmptyBlob, extFromMimeOrBuffer, isCdnUrlReachable } = require('../utils/cdnMedia');
const { hasPremonitionPower } = require('../utils/sheet');

module.exports = async function (fastify, opts) {
  const { pool, log, authRequired, requireAdmin, imageClient } = opts;

  function parseWarnings(raw) {
    if (!raw) return [];
    try {
      const p = JSON.parse(raw);
      return Array.isArray(p) ? p : [String(p)];
    } catch {
      return [String(raw)];
    }
  }

  async function resolvePremonitionRowUrls(rows) {
    const resolve = async (r) => {
      if (r.cdn_url && (!r.has_blob || await isCdnUrlReachable(r.cdn_url, r.media_mime))) {
        r.content_url = r.cdn_url;
      } else {
        r.content_url = r.raw_content_url || r.cdn_url;
      }
      delete r.raw_content_url;
      delete r.cdn_url;
      delete r.media_mime;
      delete r.has_blob;
    };
    // Each check is a request to the image host (up to 2.5 s): one by one, the admin list took
    // 11 s. Ten at a time, since the host limits connections per IP.
    for (let i = 0; i < rows.length; i += 10) await Promise.all(rows.slice(i, i + 10).map(resolve));
  }

  /* -------------------- NEW PREMONITION ROUTES -------------------- */

  // ADMIN: List all premonitions (+ recipients)
  fastify.get('/api/admin/premonitions', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {

      // Base list
      const [prems] = await pool.query(`
      SELECT p.id, p.sender_id, u.display_name AS sender_name,
             p.content_type, p.content_text,
             p.content_url AS raw_content_url,
             pm.data_url AS cdn_url,
             pm.mime AS media_mime,
             (pm.data IS NOT NULL AND OCTET_LENGTH(pm.data) > 0) AS has_blob,
             p.warnings,
             p.created_at
      FROM premonitions p
      LEFT JOIN users u ON u.id = p.sender_id
      LEFT JOIN premonition_media pm ON pm.id = CAST(SUBSTRING_INDEX(p.content_url, '/', -1) AS UNSIGNED)
        AND p.content_url LIKE '%/media/%'
      ORDER BY p.created_at DESC
      LIMIT 500
    `);

      if (prems.length === 0) return reply.send({ premonitions: [] });

      await resolvePremonitionRowUrls(prems);

      // Recipients per premonition
      const ids = prems.map(p => p.id);
      const [recips] = await pool.query(`
      SELECT pr.premonition_id, pr.user_id, pr.viewed_at,
             u.display_name, COALESCE(c.name,'') AS char_name
      FROM premonition_recipients pr
      JOIN users u ON u.id = pr.user_id
      LEFT JOIN characters c ON c.user_id = u.id
      WHERE pr.premonition_id IN (${ids.map(() => '?').join(',')})
      ORDER BY u.display_name ASC
    `, ids);

      const byPrem = new Map();
      for (const r of recips) {
        if (!byPrem.has(r.premonition_id)) byPrem.set(r.premonition_id, []);
        byPrem.get(r.premonition_id).push({
          user_id: r.user_id,
          display_name: r.display_name,
          char_name: r.char_name || null,
          viewed_at: r.viewed_at
        });
      }

      reply.send({
        premonitions: prems.map(p => ({
          ...p,
          warnings: parseWarnings(p.warnings),
          recipients: byPrem.get(p.id) || []
        }))
      });
    } catch (e) {
      log.err('Admin list premonitions failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to load premonitions' });
    }
  });


  // ADMIN: Get list of Malkavian players who possess the Premonition power
  fastify.get('/api/admin/premonitions/malkavians', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const [rows] = await pool.query(`
      SELECT
        u.id,
        u.display_name,
        c.name AS char_name,
        c.sheet
      FROM users u
      JOIN characters c ON c.user_id = u.id
      WHERE u.role <> 'admin'
        AND LOWER(TRIM(c.clan)) = 'malkavian'
      ORDER BY u.display_name ASC
    `);

      const seen = new Set();
      const malkavians = [];
      for (const r of rows) {
        if (seen.has(r.id) || !hasPremonitionPower(r.sheet)) continue;
        seen.add(r.id);
        malkavians.push({
          id: r.id,
          display_name: r.display_name,
          char_name: r.char_name || '(no character)',
        });
      }

      reply.send({ malkavians });
    } catch (e) {
      log.err('Failed to get Malkavian list', { message: e.message });
      reply.status(500).send({ error: 'Failed to get Malkavians' });
    }
  });

  // ADMIN: Upload media and store it in the DB
  fastify.post('/api/admin/premonitions/upload', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const fileData = await req.file();
      if (!fileData) {
        return reply.status(400).send({ error: 'File is required' });
      }
      const originalname = fileData.filename || 'upload';
      const mimetype = fileData.mimetype || 'application/octet-stream';
      const buffer = await fileData.toBuffer();
      const size = buffer.length;

      // Per-type size limits: 50MB for images, 500MB for video/audio
      const isImage = mimetype.startsWith('image/');
      const maxSize = isImage ? 50 * 1024 * 1024 : 500 * 1024 * 1024;
      const maxLabel = isImage ? '50MB' : '500MB';
      if (size > maxSize) {
        const sizeMB = (size / 1024 / 1024).toFixed(1);
        return reply.status(400).send({ error: `File too large (${sizeMB}MB). Max for ${isImage ? 'images' : 'video/audio'} is ${maxLabel}.` });
      }

      const ext = extFromMimeOrBuffer(buffer, mimetype, originalname);
      const filenameToUpload = 'premonitions_media_' + Date.now() + '.' + ext;
      const result = await imageClient.uploadImage(buffer, filenameToUpload);
      if (!result || !result.success) throw new Error((result && result.error) || 'CDN upload failed');
      const resultUrl = result.url;

      // CDN-only: store an empty blob for `data` (column is NOT NULL) and
      // return the CDN url directly. The media_stream_url in the response
      // points consumers at the CDN rather than the blob endpoint.
      const [ins] = await pool.query(
        'INSERT INTO premonition_media (filename, mime, size, data_url, data) VALUES (?,?,?,?,?)',
        [originalname, mimetype, size, resultUrl || null, Buffer.alloc(0)]
      );
      const media_id = ins.insertId;

      reply.send({
        media_id,
        media_mime: mimetype,
        media_stream_url: resultUrl || `/api/premonitions/media/${media_id}`
      });
    } catch (e) {
      log.err('Premonition media upload failed', { message: e.message, stack: e.stack });
      reply.status(500).send({ error: 'Failed to upload media: ' + e.message });
    }
  });

  // ADMIN: Create and send a new premonition
  fastify.post('/api/admin/premonitions/send', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const { content_type, content_text, content_url, user_ids = [], warnings = [] } = req.body;
      const sendToAllMalks = user_ids.includes('all_malkavians');

      if (!content_type || (!content_text && !content_url)) {
        return reply.status(400).send({ error: 'Type and content (text or URL) are required' });
      }

      let normalizedWarnings = [];
      if (Array.isArray(warnings)) {
        normalizedWarnings = warnings.map(w => String(w).trim()).filter(Boolean);
      } else if (typeof warnings === 'string' && warnings.trim()) {
        try {
          const parsed = JSON.parse(warnings);
          if (Array.isArray(parsed)) normalizedWarnings = parsed.map(w => String(w).trim()).filter(Boolean);
          else normalizedWarnings = [warnings.trim()];
        } catch {
          normalizedWarnings = [warnings.trim()];
        }
      }
      const warningsJson = normalizedWarnings.length ? JSON.stringify(normalizedWarnings) : null;

      // 1. Create the premonition content
      const [ins] = await pool.query(
        `INSERT INTO premonitions (sender_id, content_type, content_text, content_url, warnings)
       VALUES (?, ?, ?, ?, ?)`,
        [req.user.id, content_type, content_text || null, content_url || null, warningsJson]
      );
      const premonitionId = ins.insertId;

      // 2. Figure out who to send it to
      let targetUserIds = [];
      if (sendToAllMalks) {
        // Get all non-admin Malkavian user IDs who possess the Premonition power
        const [malks] = await pool.query(`
        SELECT DISTINCT u.id, c.sheet
        FROM users u
        JOIN characters c ON c.user_id = u.id
        WHERE u.role <> 'admin'
          AND LOWER(TRIM(c.clan)) = 'malkavian'
      `);
        targetUserIds = malks.filter(m => hasPremonitionPower(m.sheet)).map(m => m.id);
      } else {
        // Use the specific list, filtering out any non-numeric values
        targetUserIds = user_ids.map(id => parseInt(id)).filter(id => !isNaN(id));
      }

      // 3. Insert recipients
      if (targetUserIds.length > 0) {
        // Remove duplicates
        const uniqueUserIds = [...new Set(targetUserIds)];
        const values = uniqueUserIds.map(userId => [premonitionId, userId]);
        await pool.query(
          'INSERT INTO premonition_recipients (premonition_id, user_id) VALUES ?',
          [values]
        );

        // --- UPDATED: DISCORD PREMONITION DMs ---
        const discordEnabled = await getSetting('discord_enabled', 'true') === 'true';
        const notifyPrems = await getSetting('discord_notify_prems', 'true') === 'true';

        if (discordEnabled && notifyPrems && process.env.DISCORD_BOT_TOKEN) {
          try {
            const [userRows] = await pool.query(
              `SELECT u.discord_id, u.display_name, c.name AS char_name
                 FROM users u
                 LEFT JOIN characters c ON c.user_id = u.id
                WHERE u.id IN (?) AND u.discord_id IS NOT NULL AND u.discord_id != ''`,
              [uniqueUserIds]
            );

            // Log how many Discord accounts were found
            log.ok(`Discord Premonition: Found ${userRows.length} linked accounts for targets.`, { targets: uniqueUserIds });

            const appBase = getAppBase(req);
            const resolvedMedia = await resolveMediaUrl(content_url, appBase, pool);

            for (const row of userRows) {
              try {
                const who = row.char_name ? ` (${row.char_name})` : '';
                let dmMsg = `🧠 **A sudden vision pierces your mind${who}...**\n\n`;
                if (normalizedWarnings.length) {
                  dmMsg += `⚠️ **Content Warning: ${normalizedWarnings.join(', ')}**\n\n`;
                }
                if (content_text) dmMsg += `_${content_text}_\n`;

                const payload = { content: dmMsg };

                if (content_type === 'image' && resolvedMedia) {
                  payload.embeds = [{ image: { url: resolvedMedia } }];
                  payload.content += `\n👁️ **View Vision:** https://portal.attlarp.gr/media/${premonitionId}`;
                } else if (content_type === 'video') {
                  payload.content += `\n👁️ **View Vision:** https://portal.attlarp.gr/media/${premonitionId}`;
                  if (resolvedMedia) {
                    payload.content += `\n\n🎥 **Attached Media:**\n${resolvedMedia}`;
                  }
                } else if (resolvedMedia) {
                  payload.content += `\n🔗 ${resolvedMedia}`;
                }

                await sendDiscordDM(row.discord_id, payload);
                log.ok(`Premonition DM sent to ${row.display_name}`);
              } catch (dmErr) {
                log.warn(`Failed to DM Discord user ${row.discord_id} (${row.display_name})`, { error: dmErr.message });
              }
            }
          } catch (dbErr) {
            log.err('Failed to fetch Discord IDs for premonitions', { error: dbErr.message });
          }
        } else if (!discordEnabled || !notifyPrems) {
          log.warn('Discord Premonition DM Skipped: Feature is toggled OFF.', {
            enabled: discordEnabled,
            notify: notifyPrems
          });
        }
        // ------------------------------------
      }

      log.adm('Admin sent premonition', { id: premonitionId, by_user_id: req.user.id, targets: sendToAllMalks ? 'all_malks' : targetUserIds });
      reply.status(201).send({ ok: true, premonition_id: premonitionId, count: targetUserIds.length });


    } catch (e) {
      log.err('Failed to send premonition', { message: e.message, stack: e.stack });
      reply.status(500).send({ error: 'Failed to send premonition' });
    }
  });

  async function userCanUsePremonitions(user) {
    if (isAdmin(user)) return true;
    const [[ch]] = await pool.query('SELECT clan, sheet FROM characters WHERE user_id = ? LIMIT 1', [user.id]);
    return !!ch && String(ch.clan || '').trim().toLowerCase() === 'malkavian' && hasPremonitionPower(ch.sheet);
  }

  // PLAYER: Get my premonitions
  fastify.get('/api/premonitions/mine', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      if (!(await userCanUsePremonitions(req.user))) {
        reply.header('Cache-Control', 'no-store');
        return reply.status(200).send({ premonitions: [] });
      }

      const [rows] = await pool.query(`
      SELECT p.id,
             p.content_type, p.content_text,
             p.content_url AS raw_content_url,
             pm.data_url AS cdn_url,
             pm.mime AS media_mime,
             (pm.data IS NOT NULL AND OCTET_LENGTH(pm.data) > 0) AS has_blob,
             p.warnings,
             p.created_at
      FROM premonitions p
      JOIN premonition_recipients pr ON p.id = pr.premonition_id
      LEFT JOIN premonition_media pm ON pm.id = CAST(SUBSTRING_INDEX(p.content_url, '/', -1) AS UNSIGNED)
        AND p.content_url LIKE '%/media/%'
      WHERE pr.user_id = ?
      ORDER BY p.created_at DESC
    `, [req.user.id]);

      await resolvePremonitionRowUrls(rows);

      // fire & forget mark viewed
      if (rows.length > 0) {
        const ids = rows.map(r => r.id);
        pool.query(
          `UPDATE premonition_recipients
         SET viewed_at = NOW()
         WHERE user_id = ? AND premonition_id IN (${ids.map(() => '?').join(',')})
           AND viewed_at IS NULL`,
          [req.user.id, ...ids]
        ).catch(err => log.err('Failed to mark premonitions as read', { message: err.message }));
      }

      // Cache control
      reply.header('Cache-Control', 'no-store');
      reply.status(200).send({
        premonitions: rows.map(r => ({
          ...r,
          warnings: parseWarnings(r.warnings)
        }))
      });
    } catch (e) {
      log.err('Failed to get my premonitions', { message: e.message });
      reply.status(500).send({ error: 'Failed to load premonitions' });
    }
  });



  // A premonition is private to its recipients. Media ids are sequential, so
  // this must be checked on every request, not left to the id being unguessable.
  // `isMediaId` mirrors the lookup order below: a premonition_media id is matched
  // only through the premonition that links to it, otherwise :id is a premonition id.
  // (Media only reaches the browser same-site now, so <img>/<video> carry the cookie.)
  async function canViewMedia(user, id, isMediaId) {
    if (isAdmin(user)) return true; // Storytellers preview uploads before any premonition exists
    if (!(await userCanUsePremonitions(user))) return false;
    const [[row]] = await pool.query(
      `SELECT 1 FROM premonitions p
         JOIN premonition_recipients pr ON pr.premonition_id = p.id AND pr.user_id = ?
        WHERE ${isMediaId ? "p.content_url LIKE '%/media/%' AND SUBSTRING_INDEX(p.content_url, '/', -1) = ?" : 'p.id = ?'}
        LIMIT 1`,
      [user.id, isMediaId ? String(id) : id]
    );
    return !!row;
  }

  async function loadPremonitionRow(id) {
    const [pRows] = await pool.query(`
      SELECT pm.data_url, pm.mime, pm.size, pm.data, p.content_url
      FROM premonitions p
      LEFT JOIN premonition_media pm ON pm.id = CAST(SUBSTRING_INDEX(p.content_url, '/', -1) AS UNSIGNED)
        AND p.content_url LIKE '%/media/%'
      WHERE p.id=? LIMIT 1
    `, [id]);
    if (!pRows.length) return [];
    if (pRows[0].data_url || hasNonEmptyBlob(pRows[0].data)) {
      return [{ data_url: pRows[0].data_url, mime: pRows[0].mime, size: pRows[0].size, data: pRows[0].data }];
    }
    if (pRows[0].content_url && (pRows[0].content_url.startsWith('http://') || pRows[0].content_url.startsWith('https://'))) {
      return [{ data_url: pRows[0].content_url, mime: null, size: null, data: null }];
    }
    return [];
  }

  // MEDIA: Stream media from DB or return media info
  fastify.get('/api/premonitions/media/:id', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      const id = Number(req.params.id) || 0;
      const byPremonition = req.query.by === 'premonition';

      let rows = [];
      let isMediaId = false;

      if (byPremonition) {
        if (!(await canViewMedia(req.user, id, false))) return reply.status(404).send('Not found');
        rows = await loadPremonitionRow(id);
      } else {
        // :id can be either premonition_media.id (legacy /api/premonitions/media/:id)
        // or premonitions.id (Discord /media/:id links). They share numeric space, so
        // check access against both before returning 404.
        const [mRows] = await pool.query('SELECT data_url, mime, size, data FROM premonition_media WHERE id=? LIMIT 1', [id]);
        if (mRows.length > 0 && (await canViewMedia(req.user, id, true))) {
          rows = mRows;
          isMediaId = true;
        } else if (await canViewMedia(req.user, id, false)) {
          rows = await loadPremonitionRow(id);
        } else {
          // 404 rather than 403: don't confirm that someone else's vision exists.
          return reply.status(404).send('Not found');
        }
      }

      if (!rows.length) {
        return reply.status(404).send('Not found');
      }

      const { data_url, mime, size, data } = rows[0];
      const hasBlob = hasNonEmptyBlob(data);
      const cdnOk = data_url && (!hasBlob || await isCdnUrlReachable(data_url, mime));

      // Provide JSON metadata info if requested via ?info=1 or Accept: application/json
      if (req.query.info === '1' || req.headers.accept?.includes('application/json')) {
        let mediaWarnings = [];
        try {
          // Exact suffix match: LIKE '%/media/1%' also matched media 12, 100, ...
          const [wRows] = await pool.query(
            isMediaId
              ? "SELECT warnings FROM premonitions WHERE content_url LIKE '%/media/%' AND SUBSTRING_INDEX(content_url, '/', -1) = ? LIMIT 1"
              : 'SELECT warnings FROM premonitions WHERE id = ? LIMIT 1',
            [isMediaId ? String(id) : id]
          );
          if (wRows.length && wRows[0].warnings) {
            mediaWarnings = parseWarnings(wRows[0].warnings);
          }
        } catch { }

        return reply.send({
          url: cdnOk ? data_url : `/api/premonitions/media/${id}`,
          mime,
          warnings: mediaWarnings
        });
      }

      if (cdnOk) return reply.redirect(data_url, 302);
      if (!hasBlob) return reply.status(404).send('Not found');

      if (typeof data === 'string' && data.startsWith('http')) {
        return reply.redirect(data, 302);
      }

      const byteSize = Number(size) || data.length;

      // Handle HTML5 Video Range Requests (Crucial for iOS/Safari & scrubbing)
      const range = req.headers.range;
      if (range && mime && mime.startsWith('video/')) {
        const parts = range.replace(/bytes=/, '').split('-');
        const partialstart = parts[0];
        const partialend = parts[1];

        const start = parseInt(partialstart, 10);
        const end = Math.min(partialend ? parseInt(partialend, 10) : byteSize - 1, byteSize - 1);
        if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || start > end) {
          return reply.status(416).header('Content-Range', `bytes */${byteSize}`).send();
        }
        const chunksize = (end - start) + 1;

        reply.status(206);
        reply.header('Content-Range', `bytes ${start}-${end}/${byteSize}`);
        reply.header('Accept-Ranges', 'bytes');
        reply.header('Content-Length', chunksize);
        reply.header('Content-Type', mime);
        reply.header('Cache-Control', 'private, max-age=3600');

        return reply.send(data.subarray(start, end + 1));
      }

      reply.header('Content-Type', mime || 'application/octet-stream');
      reply.header('Content-Length', byteSize);
      reply.header('Accept-Ranges', 'bytes');
      reply.header('Cache-Control', 'private, max-age=3600'); // 1 hour
      reply.send(data); // send raw blob
    } catch (e) {
      log.err('Failed to stream media', { message: e.message });
      reply.status(500).send({ error: 'Failed to stream media' });
    }
  });
};
