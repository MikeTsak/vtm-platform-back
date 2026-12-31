// routes/npcChat.js
//
// Player <-> NPC direct messages, and the Storyteller side that answers them.
const { idempotencyCheck, idempotencySave } = require('../utils/idempotency');
const { convKey, loadConvSettings, historyWindow, emojiSize, mutedUserIds } = require('../utils/chatConversation');
const { messageInput } = require('../services/chatForward');
const { ever, newest, isDeleted, deletedAt, addVersions } = require('../services/chatHistory');

module.exports = async function (fastify, opts) {
  const { pool, log, authRequired, requireAdmin, requireCourt, sendPushNotification } = opts;

  // A reply may only quote a message from the same NPC<->player thread.
  // `includeQueued` is false for the player side: a player can't see (or
  // quote) an NPC message the Storyteller has queued but not released.
  async function validReplyTo(replyToId, npcId, userId, includeQueued) {
    const id = Number(replyToId);
    if (!Number.isInteger(id) || id <= 0) return null;
    const [rows] = await pool.query(
      `SELECT id FROM npc_messages WHERE id=? AND npc_id=? AND user_id=?${includeQueued ? '' : " AND status != 'queued'"}`,
      [id, Number(npcId), Number(userId)]
    );
    return rows.length ? id : null;
  }

  // ?deleted=1 (the admin chat logs): threads whose every message was deleted too.
  fastify.get('/api/admin/chat/npc-conversations/:npcId', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    const npcId = Number(req.params.npcId);
    const all = req.query.deleted === '1';
    try {
      const [rows] = await pool.query(`
      SELECT 
        u.id AS user_id,
        u.display_name,
        c.name AS char_name,
        MAX(CASE WHEN m.status != 'queued' THEN m.created_at END) AS last_message_at,
        MAX(CASE WHEN m.from_side = 'user' THEN m.created_at END) AS last_incoming_at,
        COUNT(CASE WHEN m.from_side = 'user' AND m.read_at IS NULL${all ? ` AND NOT ${isDeleted('m')}` : ''} THEN 1 END) as unread_count
      FROM ${all ? ever('npc_messages', 'm') : 'npc_messages m'}
      JOIN users u ON m.user_id = u.id
      LEFT JOIN characters c ON c.user_id = u.id -- FIXED: Changed from u.character_id = c.id
      WHERE m.npc_id = ?${all ? ` AND ${newest('npc_messages', 'm')}` : ''}
        AND (c.id IS NULL OR ((JSON_EXTRACT(c.sheet, '$.is_active') = true OR JSON_UNQUOTE(JSON_EXTRACT(c.sheet, '$.is_active')) = 'true') AND c.is_deceased = 0 AND c.is_left = 0 AND c.is_missing = 0))
      GROUP BY u.id, u.display_name, c.name
      -- MariaDB rejects aggregate aliases inside an ORDER BY expression
      -- ("reference to group function"), so the aggregates are repeated here.
      ORDER BY COALESCE(
        MAX(CASE WHEN m.from_side = 'user' THEN m.created_at END),
        MAX(CASE WHEN m.status != 'queued' THEN m.created_at END)
      ) DESC
    `, [npcId]);
      reply.send({ conversations: rows });
    } catch (e) {
      log.err('Failed to fetch NPC conversations', { npcId, message: e.message });
      reply.status(500).send({ error: 'Failed to fetch NPC conversations' });
    }
  });

  /** Admin: Get chat history between a specific NPC and a specific User */
  fastify.get('/api/admin/chat/npc-history/:npcId/:userId', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    const npcId = Number(req.params.npcId);
    const userId = Number(req.params.userId);

    try {
      const w = await historyWindow(pool, 'npc_messages', 'm', req.query);
      const [messages] = await pool.query(
        `SELECT * FROM (
        SELECT m.id, m.body, m.from_side, m.created_at, m.attachment_id, m.status, m.edited, m.read_at, m.reply_to_id, m.emoji_size, m.type, m.forwarded_from,
               m.is_pinned, m.pinned_at, m.pinned_by,
                r.id AS reply_found, LEFT(r.body, 300) AS reply_body, r.from_side AS reply_from_side,
                r.attachment_id AS reply_attachment_id
        FROM npc_messages m
        LEFT JOIN npc_messages r ON r.id = m.reply_to_id
        WHERE m.npc_id = ? AND m.user_id = ?${w.sql}
        ${w.order}
        ) sub
        ORDER BY created_at ASC, id ASC`,
        [npcId, userId, ...w.params]
      );

      const settings = await loadConvSettings(pool, convKey('npc', npcId, userId));
      reply.send({ messages, has_more: w.hasMore(messages), settings });
    } catch (e) {
      log.err('Admin fetch NPC chat history failed', { message: e.message, stack: e.stack });
      reply.status(500).send({ error: 'Failed to fetch chat history' });
    }
  });

  /** Admin: Mark NPC conversation with a user as unread so another ST can answer */
  fastify.post('/api/admin/chat/npc-unread/:npcId/:userId', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    const npcId = Number(req.params.npcId);
    const userId = Number(req.params.userId);
    const fromMessageId = req.body?.fromMessageId ? Number(req.body.fromMessageId) : null;

    if (!Number.isInteger(npcId) || npcId <= 0 || !Number.isInteger(userId) || userId <= 0) {
      return reply.status(400).send({ error: 'Valid npcId and userId are required' });
    }

    try {
      if (fromMessageId && Number.isInteger(fromMessageId) && fromMessageId > 0) {
        await pool.query(
          "UPDATE npc_messages SET read_at = NULL WHERE npc_id = ? AND user_id = ? AND from_side = 'user' AND id >= ?",
          [npcId, userId, fromMessageId]
        );
      } else {
        // If not targeting a specific message, unread all incoming user messages since the last replied NPC message
        const [lastNpc] = await pool.query(
          "SELECT created_at FROM npc_messages WHERE npc_id = ? AND user_id = ? AND from_side = 'npc' AND status != 'queued' ORDER BY created_at DESC LIMIT 1",
          [npcId, userId]
        );

        let result;
        if (lastNpc.length > 0 && lastNpc[0].created_at) {
          [result] = await pool.query(
            "UPDATE npc_messages SET read_at = NULL WHERE npc_id = ? AND user_id = ? AND from_side = 'user' AND created_at >= ?",
            [npcId, userId, lastNpc[0].created_at]
          );
        }

        // If no rows were affected (e.g. no NPC reply yet, or user messages were prior to reply), mark the latest incoming message(s) unread
        if (!result || result.affectedRows === 0) {
          await pool.query(
            "UPDATE npc_messages SET read_at = NULL WHERE id = (SELECT id FROM (SELECT id FROM npc_messages WHERE npc_id = ? AND user_id = ? AND from_side = 'user' ORDER BY created_at DESC LIMIT 1) AS t)",
            [npcId, userId]
          );
        }
      }

      const [countRows] = await pool.query(
        "SELECT COUNT(*) AS unread_count FROM npc_messages WHERE npc_id = ? AND user_id = ? AND from_side = 'user' AND read_at IS NULL",
        [npcId, userId]
      );
      const unreadCount = countRows[0]?.unread_count || 1;

      if (fastify.io) {
        fastify.io.to('admin_chat').emit('chat:refresh', { type: 'npc_unread', partnerId: npcId, userId, unreadCount });
        fastify.io.to(`user_${req.user.id}`).emit('chat:refresh', { type: 'npc_unread', partnerId: npcId, userId, unreadCount });
      }

      reply.send({ ok: true, unread_count: unreadCount });
    } catch (e) {
      log.err('Failed to mark NPC conversation unread', { npcId, userId, message: e.message });
      reply.status(500).send({ error: 'Failed to mark conversation unread' });
    }
  });

  /** Admin: Send a message from an NPC to a User */
  fastify.post('/api/admin/chat/reply-as-npc/:npcId/:userId', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    const npcId = Number(req.params.npcId);
    const userId = Number(req.params.userId);
  const { body } = req.body;

    if (!body || body.trim().length === 0) {
      return reply.status(400).send({ error: 'Message body is required' });
    }

    try {
      // Basic validation (NPC/User existence, assuming tables/data models)
      const [npcRows] = await pool.query('SELECT id FROM npcs WHERE id=?', [npcId]);
      if (npcRows.length === 0) {
        return reply.status(404).send({ error: 'NPC not found' });
      }
      const [userRows] = await pool.query('SELECT id FROM users WHERE id=?', [userId]);
      if (userRows.length === 0) {
        return reply.status(404).send({ error: 'Target user not found' });
      }

      // Insert message into the NPC chat table, sent from the 'npc' side
      await pool.query(
        'INSERT INTO npc_messages (user_id, npc_id, body, from_side) VALUES (?, ?, ?, ?)',
        [userId, npcId, body, 'npc']
      );

      log.adm('Admin replied as NPC', { admin_id: req.user.id, npc_id: npcId, to_user_id: userId });

      if (fastify.io) {
        fastify.io.to(`user_${userId}`).emit('chat:refresh', { type: 'npc', partnerId: Number(npcId) });
        fastify.io.to('admin_chat').emit('chat:refresh', { type: 'npc', partnerId: Number(npcId), userId: Number(userId) });
      }

      reply.send({ ok: true, message: 'Message sent as NPC' });
    } catch (e) {
      log.err('Admin reply as NPC failed', { message: e.message, stack: e.stack });
      reply.status(500).send({ error: 'Failed to send message as NPC' });
    }
  });

  // Player: get my conversation with an NPC
  fastify.get('/api/chat/npc-history/:npcId', { preHandler: [authRequired] }, async (req, reply) => {
    try {
      const npcId = Number(req.params.npcId);
      const userId = req.user.id;

      const w = await historyWindow(pool, 'npc_messages', 'm', req.query);
      const [rows] = await pool.query(
        `SELECT * FROM (
        SELECT m.id, m.npc_id, m.user_id, m.from_side, m.body, m.created_at, m.attachment_id, m.reply_to_id, m.edited, m.emoji_size, m.type, m.forwarded_from,
               m.is_pinned, m.pinned_at, m.pinned_by,
                r.id AS reply_found, LEFT(r.body, 300) AS reply_body, r.from_side AS reply_from_side,
                r.attachment_id AS reply_attachment_id
        FROM npc_messages m
        LEFT JOIN npc_messages r ON r.id = m.reply_to_id AND r.status != 'queued'
        WHERE m.npc_id=? AND m.user_id=? AND m.status != 'queued'${w.sql}
        ${w.order}
        ) sub
        ORDER BY created_at ASC, id ASC`,
        [npcId, userId, ...w.params]
      );

      const settings = await loadConvSettings(pool, convKey('npc', npcId, Number(userId)));
      reply.send({ messages: rows, has_more: w.hasMore(rows), settings });
    } catch (e) {
      log.err('Failed to get NPC chat history', { message: e.message });
      reply.status(500).send({ error: 'Failed to get history' });
    }
  });

  // Player: send message to an NPC
  fastify.post('/api/chat/npc/messages', { preHandler: [authRequired, idempotencyCheck], onSend: [idempotencySave] }, async (req, reply) => {
    try {
      const userId = req.user.id;
      const { npc_id } = req.body || {};
      // The typed message or a forwarded copy; attachment checked (services/chatForward.js).
      const input = await messageInput(req);
      if (input.error) return reply.status(input.status).send({ error: input.error });
      const { body, attachment_id, reply_to_id, forwarded_from } = input;

      if (!npc_id || (!attachment_id && (!body || !body.trim()))) {
        return reply.status(400).send({ error: 'NPC and content required' });
      }

      const [npcRows] = await pool.query('SELECT is_disabled FROM npcs WHERE id=?', [Number(npc_id)]);
      if (!npcRows.length || npcRows[0].is_disabled) {
        return reply.status(403).send({ error: 'Cannot send message to this NPC at this time.' });
      }

      const replyTo = await validReplyTo(reply_to_id, npc_id, userId, false);

      const size = attachment_id ? null : emojiSize(body, req.body.emoji_size);
      const [r] = await pool.query(
        'INSERT INTO npc_messages (npc_id, user_id, from_side, body, attachment_id, reply_to_id, emoji_size, forwarded_from) VALUES (?,?,?,?,?,?,?,?)',
        [Number(npc_id), userId, 'user', body ? body.trim() : '', attachment_id || null, replyTo, size, forwarded_from]
      );

      // FIX: Define the message object so notifications and the response don't crash
      const message = {
        id: r.insertId,
        npc_id: Number(npc_id),
        user_id: userId,
        from_side: 'user',
        body: body ? body.trim() : '',
        attachment_id: attachment_id || null,
        emoji_size: size,
        reply_to_id: replyTo,
        forwarded_from,
        is_pinned: 0,
        pinned_at: null,
        pinned_by: null,
        created_at: new Date()
      };

      // --- NEW: PUSH NOTIFICATIONS FOR ALL ADMINS ---
      try {
        // 1. Get NPC name and Player name for the notification title
        const [[npcInfo]] = await pool.query('SELECT name FROM npcs WHERE id=?', [npc_id]);
        const [[playerInfo]] = await pool.query('SELECT display_name FROM users WHERE id=?', [userId]);
        const [[charInfo]] = await pool.query('SELECT name FROM characters WHERE user_id=?', [userId]);

        const npcName = npcInfo?.name || 'NPC';
        const playerName = charInfo?.name || playerInfo?.display_name || 'Player';

        // Title leads with the NPC so the admin sees which of their NPCs was messaged.
        const notifTitle = `${npcName} - from ${playerName}`;
        const notifBody = message.attachment_id ? 'Image attachment' : message.body;

        // 2. Only admins who picked this NPC under "My NPCs" (Master tab) are pushed.
        // The list lives in users.ntfy_subscribed_npcs (column name predates the switch to web push).
        const [admins] = await pool.query("SELECT id, ntfy_subscribed_npcs FROM users WHERE role = 'admin'");
        const muted = await mutedUserIds(pool, admins.map((a) => a.id), `n:${npc_id}`);

        for (const admin of admins) {
          // Skip the admin who is testing/playing as this user, and one who muted this NPC.
          if (admin.id === userId || muted.has(Number(admin.id))) continue;
          let mine = [];
          try { mine = typeof admin.ntfy_subscribed_npcs === 'string' ? JSON.parse(admin.ntfy_subscribed_npcs) : admin.ntfy_subscribed_npcs; } catch (e) { }
          if (!Array.isArray(mine) || !mine.includes(Number(npc_id))) continue;
          // Not awaited, so a slow push can't stall the send. Icon = the player's avatar.
          sendPushNotification(admin.id, notifTitle, notifBody, { url: '/schrecknet', icon: `/api/users/${userId}/avatar` }, 'chat').catch(() => { });
        }
      } catch (pushErr) {
        log.err('Failed to notify admins of NPC message', { error: pushErr.message });
      }
      // ----------------------------------------------

      if (fastify.io) {
        fastify.io.to('admin_chat').emit('chat:refresh', { type: 'npc', partnerId: Number(npc_id), userId });
        fastify.io.to(`user_${userId}`).emit('chat:refresh', { type: 'npc', partnerId: Number(npc_id) });
      }

      reply.status(201).send({ message });
    } catch (e) {
      log.err('NPC send failed', { message: e.message });
      reply.status(500).send({ error: 'Failed' });
    }
  });

  // The admin chat logs' view of a thread: deleted messages and earlier texts included.
  fastify.get('/api/admin/chat/npc/history', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const npcId = Number(req.query.npc_id);
      const userId = Number(req.query.user_id);
      if (!npcId || !userId) return reply.status(400).send({ error: 'npc_id and user_id are required' });

      const w = await historyWindow(pool, 'npc_messages', 'm', req.query, { everDeleted: true });
      const [rows] = await pool.query(
        `SELECT * FROM (
        SELECT m.id, m.npc_id, m.user_id, m.from_side, m.body, m.created_at, m.attachment_id, m.status, m.edited, m.read_at, ${deletedAt('m')}
        FROM ${ever('npc_messages', 'm')}
        WHERE m.npc_id=? AND m.user_id=? AND ${newest('npc_messages', 'm')}${w.sql}
        ${w.order}
        ) sub ORDER BY created_at ASC, id ASC`,
        [npcId, userId, ...w.params]
      );

      reply.send({ messages: await addVersions(pool, 'npc_messages', rows), has_more: w.hasMore(rows) });
    } catch (e) {
      log.err('Admin: NPC history failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to get history' });
    }
  });

  fastify.post('/api/admin/chat/summarize', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    // AI generation has been disabled entirely for memory optimization
    reply.status(501).send({ error: 'AI features have been disabled to optimize server memory.' });
  });

  fastify.post('/api/admin/chat/npc/messages', { preHandler: [authRequired, requireAdmin, idempotencyCheck], onSend: [idempotencySave] }, async (req, reply) => {
    try {
      const { npc_id, user_id, queue } = req.body || {};
      // The typed message or a forwarded copy; attachment checked (services/chatForward.js).
      const input = await messageInput(req);
      if (input.error) return reply.status(input.status).send({ error: input.error });
      const { body, attachment_id, reply_to_id, forwarded_from } = input;
      if (!npc_id || !user_id || (!attachment_id && (!body || !body.trim()))) {
        return reply.status(400).send({ error: 'Missing fields' });
      }

      const status = queue ? 'queued' : 'sent';
      const replyTo = await validReplyTo(reply_to_id, npc_id, user_id, true);

      const size = attachment_id ? null : emojiSize(body, req.body.emoji_size);
      const [r] = await pool.query(
        'INSERT INTO npc_messages (npc_id, user_id, from_side, body, attachment_id, status, reply_to_id, emoji_size, forwarded_from) VALUES (?,?,?,?,?,?,?,?,?)',
        [Number(npc_id), Number(user_id), 'npc', body ? body.trim() : '', attachment_id || null, status, replyTo, size, forwarded_from]
      );

      // FIX: Define the message object so notifications and the response don't crash
      const message = {
        id: r.insertId,
        npc_id: Number(npc_id),
        user_id: Number(user_id),
        from_side: 'npc',
        body: body ? body.trim() : '',
        attachment_id: attachment_id || null,
        emoji_size: size,
        reply_to_id: replyTo,
        forwarded_from,
        is_pinned: 0,
        pinned_at: null,
        pinned_by: null,
        created_at: new Date(),
        status
      };

      if (status === 'sent') {
        // --- NEW: PUSH NOTIFICATION TO PLAYER ---
        try {
          // Find the NPC name so the player knows who is replying
          const [[npcInfo]] = await pool.query('SELECT name FROM npcs WHERE id=?', [npc_id]);
          const npcName = npcInfo?.name || 'NPC';
          const notifBody = message.attachment_id ? '📷 Image Attachment' : message.body;

          // Send push directly to the player (not awaited, see above), unless they muted this NPC.
          if (!(await mutedUserIds(pool, [user_id], `n:${npc_id}`)).size) {
            sendPushNotification(user_id, `Erebus Portal - ${npcName}`, notifBody, { url: '/schrecknet', icon: `/api/npcs/${npc_id}/avatar` }, 'chat').catch(() => { });
          }
        } catch (pushErr) {
          log.err('Failed to notify player of NPC reply', { error: pushErr.message });
        }
        // ----------------------------------------

        if (fastify.io) {
          fastify.io.to(`user_${user_id}`).emit('chat:refresh', { type: 'npc', partnerId: Number(npc_id) });
          fastify.io.to('admin_chat').emit('chat:refresh', { type: 'npc', partnerId: Number(npc_id), userId: Number(user_id) });
        }
      } else if (fastify.io) {
        // Queued: don't leak anything to the player yet — just nudge other
        // admins' Pending panels.
        fastify.io.to('admin_chat').emit('chat:refresh', { type: 'npc', partnerId: Number(npc_id), userId: Number(user_id), queued: true });
      }

      reply.status(201).send({ message });
    } catch (e) {
      reply.status(500).send({ error: 'Failed' });
    }
  });

  // --- Admin: list all currently-queued NPC messages, across every NPC/player ---
  fastify.get('/api/admin/chat/npc/queued', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const [rows] = await pool.query(`
        SELECT m.id, m.npc_id, m.user_id, m.body, m.created_at, m.attachment_id,
               n.name AS npc_name, u.display_name AS user_display_name, c.name AS char_name
        FROM npc_messages m
        JOIN npcs n ON n.id = m.npc_id
        JOIN users u ON u.id = m.user_id
        LEFT JOIN characters c ON c.user_id = u.id
        WHERE m.status = 'queued'
        ORDER BY m.created_at ASC
      `);
      reply.send({ queued: rows });
    } catch (e) {
      log.err('Admin fetch queued NPC messages failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to fetch queued messages' });
    }
  });

  // --- Admin: cancel a queued NPC message before it sends ---
  fastify.delete('/api/admin/chat/npc/queued/:id', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const [result] = await pool.query(`DELETE FROM npc_messages WHERE id=? AND status='queued'`, [req.params.id]);
      if (!result.affectedRows) return reply.status(404).send({ error: 'Queued message not found' });

      if (fastify.io) fastify.io.to('admin_chat').emit('chat:refresh', { type: 'npc_queue_cancelled' });
      reply.send({ ok: true });
    } catch (e) {
      log.err('Admin cancel queued NPC message failed', { message: e.message });
      reply.status(500).send({ error: 'Failed to cancel queued message' });
    }
  });

  // Admin: fetch ALL NPC chat messages (flat list)
  fastify.get('/api/admin/chat/npc/all', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const [rows] = await pool.query(`
      SELECT m.id, m.npc_id, m.user_id, m.from_side, m.body, m.created_at, m.status, m.attachment_id, m.edited,
             med.mime AS attachment_mime,
             COALESCE(c.name, u.display_name) AS user_name
      FROM npc_messages m
      LEFT JOIN users u ON u.id = m.user_id
      LEFT JOIN chat_media med ON m.attachment_id = med.id
      LEFT JOIN characters c ON c.user_id = u.id OR c.id = u.archived_character_id
      ORDER BY m.created_at ASC
    `);

      reply.send({ messages: rows });
    } catch (e) {
      log.err('Admin fetch ALL NPC messages failed', { message: e.message, stack: e.stack });
      reply.status(500).send({ error: 'Failed to fetch NPC messages' });
    }
  });

  // Court/Admin: fetch ALL NPC messages
  // Court users are not admins — a still-queued reply must stay invisible to
  // them exactly like it does to the player until an admin actually sends it.
  fastify.get('/api/court/chat/npc/all', { preHandler: [authRequired, requireCourt] }, async (req, reply) => {
    try {
      const [rows] = await pool.query(`
      SELECT id, npc_id, user_id, from_side, body, created_at
      FROM npc_messages
      WHERE status != 'queued'
      ORDER BY created_at ASC
    `);
      reply.send({ messages: rows });
    } catch (e) {
      reply.status(500).send({ error: 'Failed to fetch NPC messages' });
    }
  });
};
