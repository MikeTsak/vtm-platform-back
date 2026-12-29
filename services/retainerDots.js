// services/retainerDots.js
//
// Retainers dots on the character sheet are the one record of what a player
// owns; a personal retainer's sheet only says who fills them. So after every
// write: Retainers dots >= the tiers of the character's personal retainers.
// Whatever adds tiers goes through coverRetainerTiers, which adds the dots that
// are missing (and charges for them, unless told not to).
const { parseSheet, retainerDots, isRetainersEntry } = require('../utils/sheet');

const RETAINERS_ID = 'backgrounds_retainers__retainers';
const RETAINER_XP_PER_TIER = 3;
const MAX_ENTRY_DOTS = 3; // The Retainers background goes up to 3; more people are more entries.

const retainerEntries = (sheet) => [sheet.advantages?.merits, sheet.backgrounds].filter(Array.isArray).flat().filter(isRetainersEntry);

/** Adds n Retainers dots to a parsed sheet, in place: onto an entry with room (raise), else as a new entry. */
function addRetainerDots(sheet, n, { raise = false } = {}) {
  if (!(n > 0)) return sheet;
  const entries = retainerEntries(sheet);
  const room = raise && entries.find((e) => (Number(e.dots) || 0) + n <= MAX_ENTRY_DOTS);
  if (room) {
    room.dots = (Number(room.dots) || 0) + n;
    return sheet;
  }
  if (!sheet.advantages || typeof sheet.advantages !== 'object') sheet.advantages = {};
  if (!Array.isArray(sheet.advantages.merits)) sheet.advantages.merits = [];
  for (let left = n; left > 0; left -= MAX_ENTRY_DOTS) {
    const twins = retainerEntries(sheet);
    // Repeated backgrounds are numbered, as in the XP shop.
    twins.forEach((e, i) => { if (!e.instance) e.instance = i + 1; });
    const entry = { id: RETAINERS_ID, name: 'Retainers', dots: Math.min(MAX_ENTRY_DOTS, left) };
    if (twins.length) entry.instance = Math.max(...twins.map((e) => Number(e.instance) || 0)) + 1;
    sheet.advantages.merits.push(entry);
  }
  return sheet;
}

/**
 * Makes room on a character's sheet for `added` more retainer tiers. Free dots
 * are used first; the rest are added, for 3 XP each when `charge` is set.
 * Runs inside the caller's transaction and locks the character row, so call it
 * before the retainer row is written.
 * @returns {Promise<{xp:number, sheet:object}|null>} the character as it is now
 */
async function coverRetainerTiers(conn, charId, added, { charge = false, raise = false, label = '' } = {}) {
  const [[ch]] = await conn.query('SELECT xp, sheet FROM characters WHERE id=? FOR UPDATE', [charId]);
  if (!ch) return null;
  const sheet = parseSheet(ch.sheet);
  const [[{ used }]] = await conn.query('SELECT COALESCE(SUM(tier),0) AS used FROM retainers WHERE character_id=?', [charId]);
  const missing = Math.max(0, added - Math.max(0, retainerDots(sheet) - Number(used)));
  let xp = Number(ch.xp) || 0;
  if (!missing) return { xp, sheet };

  const cost = charge ? missing * RETAINER_XP_PER_TIER : 0;
  if (cost > xp) throw Object.assign(new Error(`Not enough XP (need ${cost}, have ${xp})`), { status: 400 });
  xp -= cost;
  addRetainerDots(sheet, missing, { raise });
  await conn.query('UPDATE characters SET xp = xp - ?, sheet=? WHERE id=?', [cost, JSON.stringify(sheet), charId]);
  if (cost) {
    await conn.query(
      'INSERT INTO xp_log (character_id, action, target, cost, payload) VALUES (?,?,?,?,?)',
      [charId, 'advantage', label.slice(0, 120), cost, JSON.stringify({ retainer: true })]
    );
  }
  return { xp, sheet };
}

module.exports = { RETAINERS_ID, retainerEntries, addRetainerDots, coverRetainerTiers };
