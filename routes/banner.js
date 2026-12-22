// routes/banner.js
//
// The site-wide announcement banner: public read, SSE live updates, admin write.
const { getSetting, setSetting } = require('../utils/settings');
const { sanitizeRichText } = require('../utils/sanitize');
const { bannerEmitter } = require('../services/banner');
const { seasonOpen, grassNow, parseLive, LIVE } = require('../services/snowGame');

async function bannerPayload() {
  const [enabled, message, countdown, threat, snow, live] = await Promise.all([
    getSetting('banner_enabled', 'false'),
    getSetting('banner_message', ''),
    getSetting('banner_countdown', ''),
    getSetting('masquerade_threat_level', '1'),
    getSetting('snow_enabled', 'false'),
    getSetting('snow_live', ''),
  ]);
  const ev = parseLive(live);
  const on = snow === 'true' && seasonOpen();
  return {
    banner_enabled: enabled === 'true',
    banner_message: message,
    banner_countdown: countdown,
    masquerade_threat_level: parseInt(threat, 10),
    snow_enabled: on, // the snow season ends on 8 January whatever the switch says
    snow_grass: on && grassNow(), // 25 December: grass instead of snow (GlobalBanner asks again after midnight)
    // the live event from Admin > Snow, while it runs (routes/snow.js)
    snow_live: on && ev && Date.now() < ev.until_ms ? { id: ev.id, kind: ev.kind, name: LIVE[ev.kind].name, until_ms: ev.until_ms } : null,
  };
}

module.exports = async function (fastify, opts) {
  const { log, authRequired, requireAdmin } = opts;

  // ==========================================
  // --- GLOBAL BANNER ROUTES ---
  // ==========================================

  // Public: Get global banner settings (No auth required so it loads for everyone)
  fastify.get('/api/system/banner', async (req, reply) => {
    try {
      reply.header('Cache-Control', 'no-store, no-cache, must-revalidate, private');
      reply.send(await bannerPayload());
    } catch (e) {
      reply.status(500).send({ error: 'Failed to fetch banner config' });
    }
  });

  // Public: Stream banner updates (SSE)
  fastify.get('/api/system/banner/stream', (req, reply) => {
    reply.hijack();
    reply.raw.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection': 'keep-alive',
      // No credentials on this one (public route), so a wildcard is valid —
      // kept as '*' rather than echoing origin, on purpose, so it still works
      // for any caller. X-Accel-Buffering guards against a reverse proxy
      // (e.g. nginx in front of Apache/Node on Plesk) buffering the whole
      // response instead of streaming it chunk by chunk, which can otherwise
      // present as the stream hanging or erroring out.
      'Access-Control-Allow-Origin': '*',
      'X-Accel-Buffering': 'no'
    });
    reply.raw.flushHeaders();

    // Send an initial ping to establish connection
    reply.raw.write('data: ping\n\n');

    const onUpdate = async () => {
      try {
        reply.raw.write(`data: ${JSON.stringify(await bannerPayload())}\n\n`);
      } catch (e) {
        log.err('SSE banner update fetch failed', { error: e.message });
      }
    };

    bannerEmitter.on('update', onUpdate);

    req.raw.on('close', () => {
      bannerEmitter.off('update', onUpdate);
      reply.raw.end();
    });
  });

  // Admin: Save global banner settings
  fastify.post('/api/admin/system/banner', { preHandler: [authRequired, requireAdmin] }, async (req, reply) => {
    try {
      const { banner_enabled, banner_message, banner_countdown, snow_enabled } = req.body;

      // Partial save: the Banner editor sends all three, the Calendar only the countdown.
      if (banner_enabled !== undefined) await setSetting('banner_enabled', String(banner_enabled));
      if (banner_message !== undefined) await setSetting('banner_message', sanitizeRichText(banner_message || ''));
      if (banner_countdown !== undefined) await setSetting('banner_countdown', banner_countdown || '');
      if (snow_enabled !== undefined) await setSetting('snow_enabled', String(snow_enabled === true || snow_enabled === 'true'));

      log.adm('Global banner updated', { admin_id: req.user.id });

      // Broadcast change
      bannerEmitter.emit('update');

      reply.send({ ok: true });
    } catch (e) {
      reply.status(500).send({ error: 'Failed to update banner config' });
    }
  });
};
