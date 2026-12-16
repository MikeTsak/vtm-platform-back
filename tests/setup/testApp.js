// tests/setup/testApp.js
//
// Builds a real Fastify instance for integration tests: the actual
// authMiddleware/route-plugin code the production server runs, wired to the
// isolated test database from testDb.js. External side effects (ntfy push,
// EmailJS, image uploads) are stubbed — everything auth/DB/authorization
// related is the real production code, unmocked.

// Must run before authMiddleware.fastify.js (below) is required — it
// transitively requires ../db, whose pool is built from process.env.DB_*
// the moment it's first required. See env.js for the full rationale.
require('./env');
const fastify = require('fastify');
const fastifyCookie = require('@fastify/cookie');
const fastifyMultipart = require('@fastify/multipart');
const { authRequired, optionalAuth, requireAdmin } = require('../../authMiddleware.fastify');
const { validateRetainerSheet } = require('../../utils/retainerValidation');

// Quiet by default; set VERBOSE_TEST_LOGS=1 to see route-level log output
// while debugging a failing test.
const VERBOSE = process.env.VERBOSE_TEST_LOGS === '1';
const noop = () => {};
const testLog = {
  adm: VERBOSE ? console.log : noop,
  auth: VERBOSE ? console.log : noop,
  char: VERBOSE ? console.log : noop,
  dt: VERBOSE ? console.log : noop,
  err: VERBOSE ? console.error : noop,
  info: VERBOSE ? console.log : noop,
  mail: VERBOSE ? console.log : noop,
  ok: VERBOSE ? console.log : noop,
  warn: VERBOSE ? console.warn : noop,
  xp: VERBOSE ? console.log : noop,
};

const maskEmail = (email) => {
  if (!email || typeof email !== 'string') return email;
  const [u, d] = email.trim().toLowerCase().split('@');
  if (!d) return email;
  const maskedUser = u.length <= 2 ? (u[0] || '') + '*' : u[0] + '*'.repeat(u.length - 2) + u.slice(-1);
  return `${maskedUser}@${d}`;
};

// No-op stand-ins for the "dummy rate limiter" preHandlers production also
// currently uses (see back/server.fastify.js) — real rate limiting being
// disabled is a separate, already-flagged issue, not something these tests
// assert on.
const noopLimiter = async () => {};

/**
 * @param {import('mysql2/promise').Pool} pool the isolated test-database pool
 * @returns {import('fastify').FastifyInstance}
 */
function buildTestApp(pool) {
  const app = fastify({ logger: false });

  // Route handlers across the app call `reply.status(x).json(y)` (an
  // Express-ism) — production only works because server.fastify.js adds
  // this shim itself. Mirror it here or every error path 500s in tests.
  app.decorateReply('json', function (payload) {
    return this.send(payload);
  });

  // Captures every "sent" password-reset email instead of actually sending
  // one, so tests can pull the real reset link/token out of
  // app.testResetEmails and exercise the full forgot -> reset flow.
  app.testResetEmails = [];
  app.testResetEmailError = null;

  // Same idea for push notifications: captures every call instead of hitting
  // web-push/Expo, so tests can assert who got notified (and with what
  // category) instead of just that the route didn't 500. Async, like the
  // real services/push.js, so callers doing `sendPushNotification(...).catch()`
  // (see routes/feeding.js) keep working.
  app.testPushNotifications = [];
  const capturePushNotification = async (userId, title, body, data, category) => {
    app.testPushNotifications.push({ userId, title, body, data, category });
  };

  app.register(fastifyCookie);
  app.register(fastifyMultipart, { limits: { fileSize: 500 * 1024 * 1024 } });
  // routes/auth.js calls fastify.db.query(...) rather than the pool passed in
  // opts (matches how it's decorated in the real server.fastify.js).
  app.decorate('db', pool);
  // As app.js: every POST route honours an Idempotency-Key.
  require('../../utils/idempotency').installIdempotency(app);

  app.register(require('../../routes/auth'), {
    prefix: '/api/auth',
    pool,
    log: testLog,
    maskEmail,
    authRequired,
    authLimiter: noopLimiter,
    broadcastNtfyAlert: noop, // never hit a real ntfy.sh topic from tests
    sendResetEmailWithEmailJS: async (payload) => {
      if (app.testResetEmailError) throw app.testResetEmailError;
      app.testResetEmails.push(payload);
    },
  });

  app.register(require('../../routes/debugLogin'), {
    pool,
    log: testLog,
    authRequired,
    requireAdmin,
    authLimiter: noopLimiter,
  });

  app.register(require('../../routes/adminUsers'), {
    pool,
    log: testLog,
    authRequired,
    requireAdmin,
  });

  app.register(require('../../routes/users'), {
    prefix: '/api/users',
    authRequired,
    moderateLimiter: noopLimiter,
  });

  app.register(require('../../routes/characters'), {
    pool,
    log: testLog,
    authRequired,
    requireAdmin,
    moderateLimiter: noopLimiter,
    validateRetainerSheet,
    getMimeType: () => 'image/webp',
    sharp: null, // not exercised by the routes these tests cover
    imageClient: { uploadImage: async () => ({ success: false }) },
    broadcastNtfyAlert: noop,
  });

  app.register(require('../../routes/inventory'), {
    pool,
    log: testLog,
    authRequired,
    requireAdmin,
    moderateLimiter: noopLimiter,
    imageClient: { uploadImage: async () => ({ success: false }) },
  });

  app.register(require('../../routes/characterXp'), {
    pool,
    log: testLog,
    authRequired,
  });

  app.register(require('../../routes/downtimes'), {
    pool,
    log: testLog,
    authRequired,
    requireAdmin,
    broadcastNtfyAlert: noop,
    imageClient: {
      uploadImage: async (buf, filename) => ({
        success: true,
        url: `https://img.miketsak.gr/${filename || 'downtime_test.webp'}`,
        filename: filename || 'downtime_test.webp',
      }),
    },
    sharp: null,
  });
  app.register(require('../../routes/xp'), { pool, log: testLog, authRequired, requireAdmin });
  app.register(require('../../routes/snow'), { pool, log: testLog, authRequired, requireAdmin });
  app.register(require('../../routes/adminCharacters'), { pool, log: testLog, authRequired, requireAdmin });
  app.register(require('../../routes/npcs'), { pool, log: testLog, authRequired, requireAdmin });
  app.register(require('../../routes/mechanics'), { pool, authRequired });
  app.register(require('../../routes/dice'), { pool, log: testLog, authRequired, requireAdmin });
  app.register(require('../../routes/ghouls'), { pool, log: testLog, authRequired, requireAdmin });
  app.register(require('../../routes/liveSessions'), { pool, log: testLog, authRequired, requireAdmin, moderateLimiter: (req, reply, done) => done() });

  app.register(require('../../routes/camarilla'), { pool, log: testLog, authRequired, requireAdmin });
  app.register(require('../../routes/courtActions'), { pool, log: testLog, authRequired, requireAdmin });
  app.register(require('../../routes/elysium'), { pool, log: testLog, authRequired, requireAdmin });
  app.register(require('../../routes/news'), { pool, log: testLog, authRequired, optionalAuth, requireAdmin });
  app.register(require('../../routes/premonitions'), { pool, log: testLog, authRequired, requireAdmin });
  app.register(require('../../routes/tickets'), {
    pool, log: testLog, authRequired, optionalAuth, requireAdmin, buyLimiter: noopLimiter, readLimiter: noopLimiter,
    provider: app.testProvider = { configured: () => true, checkoutUrl: (c) => `https://pay.test/${c}`, createPaymentOrder: async () => String(Date.now()) + Math.floor(Math.random() * 1000), getTransaction: async () => ({}), getWebhookKey: async () => 'KEY' },
    sendTestEmail: async (_p, to) => { (app.testTicketTestEmails ||= []).push(to); return { messageId: 'x', accepted: [to] }; },
    sendOrderEmail: async (p, id) => { (app.testTicketEmails ||= []).push(id); await p.query('UPDATE ticket_orders SET emailed_at = NOW() WHERE id = ?', [id]); return true; },
  });
  app.register(require('../../routes/jobs'), { pool, authRequired, requireAdmin });
  app.register(require('../../routes/adminStats'), { pool, log: testLog, authRequired, requireAdmin });
  app.register(require('../../routes/push'), { pool, log: testLog, authRequired, sendPushNotification: async () => {} });

  app.register(require('../../routes/disciplineAccess'), {
    pool,
    log: testLog,
    authRequired,
    requireAdmin,
    broadcastNtfyAlert: noop,
    // sendPushNotification intentionally omitted — the route calls it via
    // `?.()`, so leaving it undefined here exercises that no-op path rather
    // than needing a fake implementation.
  });

  app.register(require('../../routes/wishlist'), { pool, log: testLog, authRequired, requireAdmin });

  app.register(require('../../routes/coteries'), {
    pool,
    log: testLog,
    authRequired,
    requireAdmin,
    broadcastNtfyAlert: noop,
  });

  app.register(require('../../routes/feeding'), {
    pool,
    log: testLog,
    authRequired,
    requireAdmin,
    sendPushNotification: capturePushNotification,
  });

  app.register(require('../../routes/chat'), {
    pool,
    log: testLog,
    authRequired,
    requireAdmin,
    moderateLimiter: noopLimiter,
    uploadLimiter: noopLimiter,
    sendPushNotification: capturePushNotification,
    sharp: require('sharp'), // tests/chatMedia.test.js uploads through it
  });

  app.register(require('../../routes/npcChat'), {
    pool,
    log: testLog,
    authRequired,
    requireAdmin,
    requireCourt: authRequired,
    sendPushNotification: capturePushNotification,
  });

  app.register(require('../../routes/boons'), {
    pool,
    log: testLog,
    authRequired,
    requireAdmin,
    requireCourt: require('../../services/guards').requireCourt,
    sendPushNotification: capturePushNotification,
  });

  app.register(require('../../routes/printTool'), { pool, log: testLog, authRequired, requireAdmin });

  app.register(require('../../routes/emails'), { pool, log: testLog, authRequired, requireAdmin, sendPushNotification: capturePushNotification });
  app.register(require('../../routes/drafts'), { pool, log: testLog, authRequired });
  app.register(require('../../routes/comms'), { pool, log: testLog, authRequired, requireAdmin, sendPushNotification: capturePushNotification });

  app.testNtfyAlerts = [];
  app.register(require('../../routes/anonymousNotes'), {
    pool,
    log: testLog,
    authRequired,
    requireAdmin,
    moderateLimiter: noopLimiter,
    uploadLimiter: noopLimiter,
    sendPushNotification: capturePushNotification,
    broadcastNtfyAlert: async (message, options) => { app.testNtfyAlerts.push({ message, options }); },
    imageClient: { uploadImage: async () => ({ success: false }) },
    sharp: null,
  });

  return app;
}

module.exports = { buildTestApp };
