// utils/appVersion.js — what is running: { version: '1.3.1', commit: 'abc1234', label: '1.3.1 (abc1234)' }.
// scripts/deploy.mjs writes version.json (not in Git) and uploads it. Without
// one (never deployed from here) it is the number in package.json.
let deployed;
try {
  deployed = require('../version.json');
} catch {
  deployed = require('../package.json');
}
const { version, commit = null } = deployed;

module.exports = { version, commit, label: commit ? `${version} (${commit})` : version };
