// routes/adminUsers.js
//
// User administration, plus the session-refresh endpoint that re-issues a
// cookie after an admin changes the caller's own role or display name.
const { setAuthCookie } = require('../utils/authCookie');
const { issueToken } = require('../services/token');
const { parseSheet } = require('../utils/sheet');
const { clearTokenVersionCache } = require('../utils/tokenVersion');
const { eraseUser, archiveImages, ERASED_ITEMS_SQL } = require('../services/userErasure');
const { buildUserExport } = require('../services/userExport');
const { extFromMimeOrBuffer } = require('../utils/cdnMedia');

const FILE_TYPES = {
  jpg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp',
  mp4: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime', ogg: 'audio/ogg', mp3: 'audio/mpeg',
};

module.exports = async function (fastify, opts) {
  const { pool, log, authRequired, requireAdmin, imageClient } = opts;

  /* -------------------- Admin views -------------------- */
  fastify.get('/api/admin/users', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    // We added u.discord_id to the SELECT list here
    const [rows] = await pool.query(
      `SELECT u.id, u.email, u.display_name, u.role, u.discord_id, u.erased_at,
            (u.avatar_url IS NOT NULL OR u.avatar_url_thumb IS NOT NULL) AS has_avatar,
            c.id AS character_id, c.name AS char_name, c.clan, c.sheet, c.xp,
            c.is_deceased, c.is_left, c.is_missing
     FROM users u
     LEFT JOIN characters c ON c.user_id=u.id
     WHERE u.archived_character_id IS NULL
     ORDER BY u.created_at DESC`
    );

    rows.forEach(r => {
      r.sheet = parseSheet(r.sheet);
    });

    log.adm('Admin users list', { count: rows.length });
    reply.send({ users: rows });
  });


  // Update a user (admin only)

  fastify.patch('/api/admin/users/:id', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) {
        return reply.status(400).send({ error: 'Invalid user id' });
      }

      const { display_name, email, role, discord_id } = req.body || {};
      const fields = [];
      const vals = [];

      // 1. Handle Role
      const validRoles = new Set(['user', 'courtuser', 'admin']);
      let roleChanged = false;
      if (role !== undefined) {
        const r = String(role);
        if (!validRoles.has(r)) {
          return reply.status(400).send({ error: 'Invalid role' });
        }
        fields.push('role=?'); // FIXED: Ensure this is single =
        vals.push(r);
        roleChanged = true;
      }

      // 2. Handle Display Name
      let nameChanged = false;
      if (display_name !== undefined) {
        const name = String(display_name).trim();
        if (!name) return reply.status(400).send({ error: 'Display name cannot be empty' });
        fields.push('display_name=?');
        vals.push(name);
        nameChanged = true;
      }

      // 3. Handle Email
      let emailChanged = false;
      if (email !== undefined) {
        const normEmail = String(email).trim().toLowerCase();
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normEmail)) {
          return reply.status(400).send({ error: 'Invalid email' });
        }
        // Check for duplicates
        const [dup] = await pool.query('SELECT id FROM users WHERE email=? AND id<>?', [normEmail, id]);
        if (dup.length) return reply.status(409).send({ error: 'Email already in use' });

        fields.push('email=?');
        vals.push(normEmail);
        emailChanged = true;
      }

      // 4. Handle Discord ID (New Logic)
      if (discord_id !== undefined) {
        const did = String(discord_id).trim();
        fields.push('discord_id=?');
        vals.push(did);
      }

      if (!fields.length) return reply.status(400).send({ error: 'Nothing to update' });

      // Perform Update
      vals.push(id);
      await pool.query(`UPDATE users SET ${fields.join(', ')} WHERE id=?`, vals);
      // authRequired reads the live role through this cache; drop it so a role change is felt now, not in 15s.
      clearTokenVersionCache(id);

      // Return updated row (Include discord_id in select)
      const [[row]] = await pool.query(
        `SELECT u.id, u.email, u.display_name, u.role, u.discord_id, u.token_version,
              c.id AS character_id, c.name AS char_name, c.clan, c.xp
       FROM users u
       LEFT JOIN characters c ON c.user_id = u.id
       WHERE u.id=?`,
        [id]
      );

      if (!row) return reply.status(404).send({ error: 'User not found after update' });

      // Refresh token if self-edit — the admin's existing cookie still carries
      // the OLD role/name/email claims, so re-mint it with the new ones.
      const selfEdit = id === req.user.id;
      if (selfEdit && (roleChanged || nameChanged || emailChanged)) {
        const freshToken = issueToken({
          id: row.id,
          email: row.email,
          display_name: row.display_name,
          role: row.role,
          token_version: row.token_version,
        });
        setAuthCookie(req, reply, freshToken);
        return reply.send({ user: row });
      }

      log.adm('Admin updated user', { admin_id: req.user.id, user_id: id, fields });
      reply.send({ user: row });

    } catch (e) {
      log.err('Admin update user failed', { message: e.message, stack: e.stack });
      reply.status(500).send({ error: 'Failed to update user' });
    }
  });

  // Erase a player on request (GDPR): services/userErasure.js. The admin types
  // the account's email to confirm; it cannot be undone.
  fastify.post('/api/admin/users/:id/erase', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) return reply.status(400).send({ error: 'Invalid user id' });
    if (id === req.user.id) return reply.status(400).send({ error: 'You cannot erase your own account' });
    const [[u]] = await pool.query('SELECT email FROM users WHERE id = ?', [id]);
    if (!u) return reply.status(404).send({ error: 'User not found' });
    if (String(req.body?.confirm_email || '').trim().toLowerCase() !== String(u.email).toLowerCase()) {
      return reply.status(400).send({ error: 'Type the account email exactly to confirm' });
    }

    const conn = await pool.getConnection();
    let result;
    try {
      await conn.beginTransaction();
      result = await eraseUser(conn, id);
      await conn.commit();
    } catch (e) {
      await conn.rollback().catch(() => {});
      log.err('User erasure failed', { user_id: id, message: e.message });
      return reply.status(500).send({ error: 'Erasure failed; nothing was changed' });
    } finally {
      conn.release();
    }
    if (!result) return reply.status(409).send({ error: 'This account cannot be erased (admin, archive or already erased)' });

    clearTokenVersionCache(id);
    const images = await archiveImages(pool, id, imageClient, log);
    log.adm('User erased (GDPR)', { user_id: id, by_user_id: req.user.id, rows: result.rows, characters: result.characters, images });
    reply.send({ ok: true, rows: result.rows, characters: result.characters, images });
  });

  // Everything about one person as JSON (services/userExport.js): the player's
  // own export plus what an erasure blanked.
  fastify.get('/api/admin/users/:id/export', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    const id = Number(req.params.id);
    const payload = await buildUserExport(pool, id, { admin: true });
    if (!payload) return reply.status(404).send({ error: 'User not found' });
    log.adm('Admin exported user data', { user_id: id, by_user_id: req.user.id });
    reply
      .header('Content-Type', 'application/json; charset=utf-8')
      .header('Content-Disposition', `attachment; filename="user-${id}-data.json"`)
      .header('Cache-Control', 'no-store')
      .send(JSON.stringify(payload, null, 2));
  });

  // What an erasure blanked, for the Storytellers.
  fastify.get('/api/admin/users/:id/erased-content', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    const [rows] = await pool.query(ERASED_ITEMS_SQL, [Number(req.params.id)]);
    reply.send({ items: rows });
  });

  // One kept image file or blob (an item listed with `bytes`), admin only.
  fastify.get('/api/admin/erased-content/:id/file', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    const [[row]] = await pool.query(
      "SELECT original FROM erased_content WHERE id = ? AND (source_column IN ('data', 'avatar') OR source_column LIKE '%:file')",
      [Number(req.params.id)]
    );
    if (!row?.original) return reply.status(404).send({ error: 'Not found' });
    const ext = extFromMimeOrBuffer(row.original, '');
    reply
      .header('Content-Type', FILE_TYPES[ext] || 'application/octet-stream')
      .header('Cache-Control', 'private, no-store')
      .send(row.original);
  });

  // 2) Auth: refresh current user's token from DB (useful beyond admin flow)
  fastify.post('/api/auth/refresh', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      const [[u]] = await pool.query(
        'SELECT id, email, display_name, role, token_version FROM users WHERE id=?',
        [req.user.id]
      );
      if (!u) return reply.status(404).send({ error: 'User not found' });
      // A debug session (routes/debugLogin.js) keeps its own short-lived token:
      // re-minting here would drop `imp` and turn it into a normal 7d login.
      if (req.user.imp) return reply.send({ user: u });
      const token = issueToken(u);
      setAuthCookie(req, reply, token);
      reply.send({ user: u });
    } catch (e) {
      reply.status(500).send({ error: 'Failed to refresh token' });
    }
  });
};
