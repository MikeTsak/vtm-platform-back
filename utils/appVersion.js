// utils/appVersion.js — what is running: { version: '1.0.383', commit: 'abc1234' | null }.
// scripts/deploy.mjs writes version.json (not in Git); the server has no .git to ask.
const { version } = require('../package.json');

let commit = null;
try {
  const deployed = require('../version.json');
  if (deployed.version === version) commit = deployed.commit || null;
} catch { /* never deployed from here */ }

module.exports = { version, commit, label: commit ? `${version} (${commit})` : version };
