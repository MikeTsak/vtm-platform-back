// tests/setup/env.js
//
// MUST be required before anything that touches back/db.js (directly or
// transitively, e.g. authMiddleware.fastify.js -> utils/tokenVersion.js).
// db.js builds its connection pool once, at require time, from
// process.env.DB_*. Overriding DB_NAME here — before that first require —
// makes every module that imports the app's normal db.js singleton (not
// just the ones tests explicitly wire up) transparently point at the
// isolated test database instead of real dev/production data.
//
// Loaded as a Vitest `setupFiles` entry (runs first, per test-file worker)
// AND required directly by tests/setup/globalSetup.js, which Vitest runs in
// a separate process where `setupFiles` doesn't apply.
require('dotenv').config();

const REAL_DB_NAME = process.env.DB_NAME || 'vtm';
process.env.TEST_DB_NAME = process.env.TEST_DB_NAME || `${REAL_DB_NAME}_test`;
process.env.DB_NAME = process.env.TEST_DB_NAME;

// services/media.js holds the PRODUCTION image host client (img.miketsak.gr,
// with the real key from .env), used directly by services/chatMedia.js. Tests
// must never upload there: every upload fails here, and a test that needs one
// swaps in its own fake. (Loading media.js opens no connection.)
require('../../services/media').imageClient.uploadImage = async () => {
  throw new Error('Tests never upload to the real image host (tests/setup/env.js)');
};

// The snow game is only open December to 8 January (services/snowGame.js
// seasonOpen): keep it open for the snow tests all year round.
process.env.SNOW_SEASON_ALWAYS_OPEN = 'true';
// ...and never closed for the grass days (25-26 December); tests/snowGrass.test.js turns them on.
process.env.SNOW_GRASS = 'false';
