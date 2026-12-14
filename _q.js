require('dotenv').config({ quiet: true });
const pool = require('./db');
(async () => {
  console.log((await pool.query("SELECT setting_key, setting_value FROM app_settings WHERE setting_key IN ('snow_casino_days','snow_enabled')"))[0]);
  console.log((await pool.query(`SELECT u.id uid, u.role, c.id cid, c.name, c.is_hidden, g.balance, g.total FROM snow_game g JOIN characters c ON c.id=g.character_id JOIN users u ON u.id=c.user_id WHERE g.season='2026' AND g.balance > 1e6 AND u.role <> 'admin' ORDER BY g.balance DESC LIMIT 6`))[0]);
  process.exit(0);
})();
