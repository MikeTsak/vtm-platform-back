// Player-entered life dates are set once (user ruling 2026-10-30): an empty date
// may be filled in by the player, a filled one is locked and only a Storyteller
// (admin routes, which skip this) can change or clear it. When the player set
// each one is kept in `datesSetAt` so the Storyteller can see it.
//   character sheet: birthDate, deathDate (the Embrace)
//   retainer sheet:  birthDate, ghouledDate

const CHARACTER_DATES = ['birthDate', 'deathDate'];
const RETAINER_DATES = ['birthDate', 'ghouledDate'];

const isDate = (v) => {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
  const [y, m, d] = v.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
};

const MIN_ADULT_AGE = 18;

const toISODate = (d) => {
  if (!d) return null;
  const dt = d instanceof Date ? d : new Date(d);
  return Number.isNaN(dt.getTime()) ? null : dt.toISOString().slice(0, 10);
};

/** True when `refStr` is on or after the `minAge`th birthday of `birthStr` (YYYY-MM-DD). */
function isAtLeastAge(birthStr, refStr, minAge = MIN_ADULT_AGE) {
  if (!isDate(birthStr) || !isDate(refStr)) return false;
  const [by, bm, bd] = birthStr.split('-').map(Number);
  const [ry, rm, rd] = refStr.split('-').map(Number);
  return Date.UTC(by + minAge, bm - 1, bd) <= Date.UTC(ry, rm - 1, rd);
}

/**
 * Enforce 18+ (no minors/children) on character, retainer, and ghoul life dates.
 * Returns an error string, or null when valid.
 * @param {object} sheet
 * @param {'character'|'retainer'} kind
 * @param {{ now?: Date, createdAt?: Date|string }} [opts]
 */
function validateSheetDates(sheet, kind = 'character', opts = {}) {
  if (!sheet || typeof sheet !== 'object') return null;
  const now = opts.now || new Date();
  const today = toISODate(now);
  const birth = sheet.birthDate;

  if (birth !== undefined && birth !== null && birth !== '') {
    if (!isDate(birth)) return 'Birth date must be a valid YYYY MM DD date.';
    if (birth > today) return 'Birth date cannot be in the future.';
    if (!isAtLeastAge(birth, today, MIN_ADULT_AGE)) {
      return 'Characters, retainers, and ghouls must be at least 18 years old: no minors allowed.';
    }
  }

  if (kind === 'character') {
    const death = sheet.deathDate;
    if (death !== undefined && death !== null && death !== '') {
      if (!isDate(death)) return 'Embrace date must be a valid YYYY MM DD date.';
      if (death > today) return 'Embrace date cannot be in the future.';
      if (birth && isDate(birth)) {
        if (death < birth) return 'Embrace date cannot be before birth date.';
        if (!isAtLeastAge(birth, death, MIN_ADULT_AGE)) {
          return 'A character cannot be Embraced as a minor: must be at least 18 years old at the Embrace.';
        }
      }
    }
  } else if (kind === 'retainer') {
    const ghouled = sheet.ghouledDate;
    if (ghouled !== undefined && ghouled !== null && ghouled !== '') {
      if (!isDate(ghouled)) return 'Ghouling date must be a valid YYYY MM DD date.';
      if (ghouled > today) return 'Ghouling date cannot be in the future.';
      if (birth && isDate(birth)) {
        if (ghouled < birth) return 'Ghouling date cannot be before birth date.';
        if (sheet.isGhoul === true && !isAtLeastAge(birth, ghouled, MIN_ADULT_AGE)) {
          return 'A ghoul cannot be ghouled as a minor: must be at least 18 years old at ghouling.';
        }
      }
    } else if (sheet.isGhoul === true && birth && isDate(birth) && opts.createdAt) {
      const createdISO = toISODate(opts.createdAt);
      if (createdISO && !isAtLeastAge(birth, createdISO, MIN_ADULT_AGE)) {
        return 'A ghoul cannot be ghouled as a minor: must be at least 18 years old at ghouling.';
      }
    }
  }

  return null;
}

/**
 * The date fields (and `datesSetAt`) to write, from the stored sheet and what
 * the player sent. Spread the result over the sheet being saved.
 */
function setOnceDates(stored, incoming, keys, now = new Date()) {
  const s = stored || {};
  const inc = incoming || {};
  const out = {};
  const setAt = { ...(s.datesSetAt || {}) };
  for (const k of keys) {
    if (s[k]) out[k] = s[k];
    else if (isDate(inc[k])) { out[k] = inc[k]; setAt[k] = now.toISOString(); }
    else out[k] = undefined;
  }
  out.datesSetAt = Object.keys(setAt).length ? setAt : undefined;
  return out;
}

// Same, applied to a whole sheet the player sent; undefined keys are dropped.
function withSetOnceDates(stored, sheet, keys, now) {
  const merged = { ...(sheet || {}), ...setOnceDates(stored, sheet, keys, now) };
  for (const k of [...keys, 'datesSetAt']) if (merged[k] === undefined) delete merged[k];
  return merged;
}

// --- Storyteller push when a player fills in a date -------------------------
// Ages mirror front/src/utils/ages.js. ponytail: a ghoul's apparent age here
// ignores starved cycles (dates are set early, before any starvation); the
// sheet shows the full working.
const YEAR_MS = 365.2425 * 864e5;
const yearsBetween = (a, b) => Math.max(0, Math.floor((new Date(b) - new Date(a)) / YEAR_MS));
const fmt = (v) => (v ? new Date(v).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }) : '?');

/** Markdown push body, or null when this save set no new date. */
function newDatesMessage(stored, saved, keys, { who, retainerName, createdAt, now = new Date() }) {
  const s = stored || {};
  const fresh = keys.filter((k) => !s[k] && saved?.[k]);
  if (!fresh.length) return null;
  const birth = saved.birthDate;
  const real = birth ? yearsBetween(birth, now) : null;
  let apparent = null;
  let dates;
  if (!retainerName) {
    if (birth && saved.deathDate) apparent = yearsBetween(birth, saved.deathDate);
    dates = `born **${fmt(birth)}**, Embraced **${fmt(saved.deathDate)}**`;
  } else if (saved.isGhoul === true) {
    const ghouled = saved.ghouledDate || createdAt || now;
    if (birth) {
      const crone = (saved.flaws || []).some((f) => /crone's curse/i.test(String(f?.name || '')));
      apparent = Math.min(yearsBetween(birth, ghouled), real) + (crone ? 10 : 0);
    }
    dates = `born **${fmt(birth)}**, ghouled **${fmt(saved.ghouledDate)}**`;
  } else {
    apparent = real;
    dates = `born **${fmt(birth)}**`;
  }
  const subject = retainerName ? `the dates of **${retainerName}** (${saved.isGhoul === true ? 'ghoul' : 'mortal retainer'})` : 'their dates';
  return `**${who}** set ${subject}: ${dates}.\nApparent age **${apparent ?? '?'}**, true age **${real ?? '?'}**.`;
}

/**
 * Fire-and-forget ntfy push to the Storytellers after a player's save. `deps`
 * is the route's { pool, log, broadcastNtfyAlert } (stubbed in tests); `userId`
 * is the player who saved, their character's name is used as "who".
 */
async function notifyNewDates(deps, userId, stored, saved, keys, opts = {}) {
  const { pool, log, broadcastNtfyAlert } = deps;
  if (typeof broadcastNtfyAlert !== 'function') return;
  try {
    if (!newDatesMessage(stored, saved, keys, { ...opts, who: '' })) return;
    const [[ch]] = await pool.query('SELECT name FROM characters WHERE user_id=? ORDER BY id ASC LIMIT 1', [userId]);
    const message = newDatesMessage(stored, saved, keys, { ...opts, who: ch?.name || 'A player' });
    await broadcastNtfyAlert(message, { title: 'Dates set', tags: 'calendar', priority: 'default' });
  } catch (e) {
    log?.err('Dates push failed', { message: e.message });
  }
}

module.exports = { CHARACTER_DATES, RETAINER_DATES, setOnceDates, withSetOnceDates, newDatesMessage, notifyNewDates, isAtLeastAge, validateSheetDates };
