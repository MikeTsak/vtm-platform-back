const { buildUserExport } = require('../services/userExport');

module.exports = async function (fastify, opts) {
  const { authRequired, moderateLimiter } = opts;
  const exportPreHandler = moderateLimiter ? [authRequired, moderateLimiter] : [authRequired];

  // GET /api/users/me/export - GDPR self-serve personal data export (JSON)
  fastify.get('/me/export', { preHandler: exportPreHandler }, async (req, reply) => {
    const payload = await buildUserExport(fastify.db, req.user.id);
    if (!payload) return reply.status(404).send({ error: 'User not found' });

    reply
      .header('Content-Type', 'application/json; charset=utf-8')
      .header('Content-Disposition', 'attachment; filename="erebus-portal-data.json"')
      .header('Cache-Control', 'no-store')
      .send(JSON.stringify(payload, null, 2));
  });

  // PATCH /api/users/me/ui_sounds
  fastify.patch('/me/ui_sounds', { preHandler: [authRequired] }, async (req, reply) => {
    const { enabled } = req.body;
    await fastify.db.query('UPDATE users SET ui_sounds_enabled = ? WHERE id = ?', [enabled ? 1 : 0, req.user.id]);
    reply.send({ ok: true, ui_sounds_enabled: !!enabled });
  });

  // GET /api/users/search?q=query
  fastify.get('/search', { preHandler: [authRequired] }, async (req, reply) => {
    const { q } = req.query;
    if (!q || q.length < 2) return reply.send({ users: [] });
    
    const searchStr = `%${q}%`;
    const [rows] = await fastify.db.query(
      'SELECT id, display_name, email FROM users WHERE (email LIKE ? OR display_name LIKE ?) AND archived_character_id IS NULL AND erased_at IS NULL LIMIT 10',
      [searchStr, searchStr]
    );
    reply.send({ users: rows });
  });

  // More user routes can be added here...
};
