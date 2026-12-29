// utils/xpPurchase.js
//
// Server-authoritative XP purchases. The client says WHAT it wants to buy
// (type + target, plus the chosen power / specialty / merit entry); the server
// reads the current state from the STORED sheet, works out the next level and
// the price itself, and writes exactly that one change. Everything else in a
// client-sent `patchSheet` is ignored, so a crafted request can't rewrite the
// rest of the sheet, buy several dots for the price of one, or claim an
// out-of-clan discipline is in-clan.
//
// Shared by the player route (routes/characterXp.js), the Storyteller route
// (routes/xp.js) and the NPC route (routes/npcs.js). Storytellers keep
// unrestricted editing through the admin sheet editor; this path only skips
// the discipline-unlock gate for them.
const CATALOG = require('../data/rulesCatalog.json');
const INGRAINED_FLAWS = require('../data/ingrainedDisciplineFlaws.json');
const { xpCost } = require('./xpCost');
const { bloodPotencyLimits, bloodPotencyLimitMessage } = require('./bloodPotencyLimits');
const { parseSheet } = require('./sheet');
const { isPredatorDiscipline } = require('../data/predatorDisciplines');
const { checkSubmission, ACTIONS_PER_CYCLE } = require('../services/downtimeSchedule');

// House rule: a dot of Attribute, Discipline or Blood Potency costs the XP AND a downtime action
// (Skills, Rituals and merits are XP only). Mirrored by DOWNTIME_TRAINED in the front's CharacterView.
const DOWNTIME_TRAINED = ['attribute', 'discipline', 'blood_potency', 'ingrained_discipline_flaw'];
const needsDowntime = (body) => DOWNTIME_TRAINED.includes(body?.type) && body?.disciplineKind !== 'select';

class PurchaseError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const fail = (status, message) => { throw new PurchaseError(status, message); };

const ATTRIBUTES = ['Strength', 'Dexterity', 'Stamina', 'Charisma', 'Manipulation', 'Composure', 'Intelligence', 'Wits', 'Resolve'];
const SKILLS = [
  'Athletics', 'Brawl', 'Craft', 'Drive', 'Firearms', 'Larceny', 'Melee', 'Stealth', 'Survival',
  'Animal Ken', 'Etiquette', 'Insight', 'Intimidation', 'Leadership', 'Performance', 'Persuasion', 'Streetwise', 'Subterfuge',
  'Academics', 'Awareness', 'Finance', 'Investigation', 'Medicine', 'Occult', 'Politics', 'Science', 'Technology',
];
const MAX_BLOOD_POTENCY = 10;
// Backgrounds can be held more than once as separate entries (three Havens, two
// different Contacts); any other merit is one entry that gets raised. Herd is
// one entry too: feeding reads a single Herd, so a second would be XP for nothing.
// Mirrored in front/src/utils/dotSpec.js.
const isRepeatableMerit = (id) => /^backgrounds_/.test(id) && id !== 'backgrounds_herd__herd';
// Is this sheet entry the catalog advantage `id`/`name`? Entries from character
// creation may have no id: those match by name, ignoring a note in brackets.
const plainName = (s) => String(s || '').replace(/\(.*?\)/g, '').trim().toLowerCase();
const isSameAdvantage = (e, id, name) => (e?.id ? e.id === id : !!e?.name && plainName(e.name) === plainName(name));
const RITUAL_KINDS = { ritual: ['blood_sorcery', 'Blood Sorcery'], ceremony: ['oblivion', 'Oblivion'] };

const num = (v) => Number(v) || 0;
const keyOf = (p) => String((p && typeof p === 'object') ? (p.id || p.name || '') : (p || '')).toLowerCase();
const skillDots = (node) => (node && typeof node === 'object' ? num(node.dots) : num(node));

/** Allowed dot ratings for a catalog merit/flaw, from its display string ('•', '• - •••', '•• or ••••', '• +'). */
function allowedDots(dotsText) {
  const text = String(dotsText || '');
  const count = (s) => (s.match(/•/g) || []).length;
  if (/thin-blood/i.test(text)) return [1, 2, 3, 4, 5];
  if (text.includes('+')) { const lo = count(text) || 1; return Array.from({ length: 6 - lo }, (_, i) => lo + i); }
  if (text.includes('-') || /\bto\b/i.test(text)) {
    const [a, b] = text.split(/\s*(?:-|\bto\b)\s*/i).map(count);
    return Array.from({ length: Math.max(0, b - a + 1) }, (_, i) => a + i);
  }
  return text.split(/\bor\b/).map(count).filter(Boolean);
}

/** Find a power in the catalog by id or name. */
function findPower(discipline, idOrName) {
  const powers = CATALOG.disciplines[discipline]?.powers || {};
  const k = String(idOrName || '').toLowerCase();
  if (!k) return null;
  for (const [id, p] of Object.entries(powers)) {
    if (id.toLowerCase() === k || String(p.name).toLowerCase() === k) return { id, ...p };
  }
  return null;
}

/** "Protean •", "Auspex ••" → unmet requirements against the given dots. Mirrors the picker's parseAmalgam. */
function unmetAmalgam(amalgam, dots) {
  if (!amalgam) return [];
  return String(amalgam).split(/(?:,|&|\+|and)/i).map(s => s.trim()).filter(Boolean).filter(part => {
    const disc = (part.match(/^[^\d•●○]+/) || [part])[0].trim().replace(/[:.-]+$/, '');
    const need = Math.max((part.match(/[•●○]/g) || []).length, parseInt((part.match(/\b(\d+)\b/) || [])[1], 10) || 1);
    const haveKey = Object.keys(dots).find(d => d.toLowerCase() === disc.toLowerCase());
    return num(haveKey ? dots[haveKey] : 0) < need;
  });
}

/** Owned powers, de-duplicated by identity and given their real tier (older saves stored the slot level). */
function cleanPowers(discipline, list) {
  const seen = new Set();
  const out = [];
  for (const raw of Array.isArray(list) ? list : []) {
    const k = keyOf(raw);
    if (!k || seen.has(k)) continue;
    seen.add(k);
    const p = typeof raw === 'object' ? { ...raw } : { id: raw, name: raw };
    const known = findPower(discipline, p.id || p.name);
    out.push(known ? { ...p, id: known.id, name: p.name || known.name, level: known.level } : p);
  }
  return out;
}

function disciplineKind(clan, discipline) {
  if (clan === 'Caitiff') return 'caitiff';
  return (CATALOG.disciplines[discipline]?.clanAffinity || []).includes(clan) ? 'clan' : 'other';
}

/** Rejects a purchase the client priced against a different sheet than the one stored (stale tab, double submit). */
function expectLevel(body, actual, what) {
  if (body.newLevel != null && body.newLevel !== '' && Number(body.newLevel) !== actual) {
    fail(409, `Your sheet is out of date (${what} is now ${actual - 1}). Reload and try again.`);
  }
}

/**
 * Applies one purchase to a stored sheet.
 * @param {object} args
 * @param {object} args.sheet    the stored sheet (parsed)
 * @param {string} args.clan     the stored clan
 * @param {object} args.body     { type, target, newLevel?, disciplineKind?, powerId?, powerName?, specialty?, dots?, patchSheet? }
 * @param {boolean} args.isAdmin Storyteller acting: skips the out-of-clan unlock gate
 * @param {(discipline:string)=>Promise<number|null>} [args.unlockedTo] ST-granted cap for an out-of-clan discipline
 * @returns {Promise<{sheet:object, cost:number, from:number|null, to:number|null}>}
 */
async function applyPurchase({ sheet: storedSheet, clan, body, isAdmin = false, unlockedTo = async () => null }) {
  const sheet = JSON.parse(JSON.stringify(parseSheet(storedSheet) || {}));
  const { type, target } = body || {};
  const patch = (body?.patchSheet && typeof body.patchSheet === 'object') ? body.patchSheet : {};

  switch (type) {
    case 'attribute': {
      if (!ATTRIBUTES.includes(target)) fail(400, `Unknown attribute: ${target}`);
      const from = num(sheet.attributes?.[target] ?? 1);
      const to = from + 1;
      if (to > 5) fail(400, `${target} is already at 5.`);
      expectLevel(body, to, target);
      sheet.attributes = { ...(sheet.attributes || {}), [target]: to };
      return { sheet, cost: xpCost({ type, newLevel: to }), from, to };
    }

    case 'skill': {
      if (!SKILLS.includes(target)) fail(400, `Unknown skill: ${target}`);
      const node = sheet.skills?.[target];
      const from = skillDots(node);
      const to = from + 1;
      if (to > 5) fail(400, `${target} is already at 5.`);
      expectLevel(body, to, target);
      const specialties = node && typeof node === 'object' && Array.isArray(node.specialties) ? node.specialties : [];
      sheet.skills = { ...(sheet.skills || {}), [target]: { ...(typeof node === 'object' ? node : {}), dots: to, specialties } };
      return { sheet, cost: xpCost({ type, newLevel: to }), from, to };
    }

    case 'specialty': {
      if (!SKILLS.includes(target)) fail(400, `Unknown skill: ${target}`);
      const spec = String(body.specialty ?? '').trim();
      if (!spec || spec.length > 60) fail(400, 'A specialty needs a name of up to 60 characters.');
      const node = sheet.skills?.[target];
      const dots = skillDots(node);
      if (dots < 1) fail(400, `You need at least one dot in ${target} to take a specialty.`);
      const specialties = node && typeof node === 'object' && Array.isArray(node.specialties) ? node.specialties : [];
      if (specialties.some(s => String(s).toLowerCase() === spec.toLowerCase())) fail(400, `You already have ${spec}.`);
      sheet.skills = { ...(sheet.skills || {}), [target]: { ...(typeof node === 'object' ? node : {}), dots, specialties: [...specialties, spec] } };
      return { sheet, cost: xpCost({ type }), from: null, to: null };
    }

    case 'blood_potency': {
      if (clan === 'Thin-blood') fail(400, 'Thin-blood Blood Potency cannot be raised with XP.');
      const from = num(sheet.blood_potency ?? 1);
      const to = from + 1;
      if (to > MAX_BLOOD_POTENCY) fail(400, `Blood Potency is already at ${MAX_BLOOD_POTENCY}.`);
      const limits = bloodPotencyLimits(sheet.generation);
      if (to > limits.max) fail(400, bloodPotencyLimitMessage(sheet.generation, limits));
      expectLevel(body, to, 'Blood Potency');
      sheet.blood_potency = to;
      return { sheet, cost: xpCost({ type, newLevel: to }), from, to };
    }

    case 'discipline': {
      if (!CATALOG.disciplines[target]) fail(400, `Unknown discipline: ${target}`);
      sheet.disciplines = { ...(sheet.disciplines || {}) };
      sheet.disciplinePowers = { ...(sheet.disciplinePowers || {}) };
      const owned = cleanPowers(target, sheet.disciplinePowers[target]);
      const from = num(sheet.disciplines[target]);
      const free = body.disciplineKind === 'select';
      const to = free ? from : from + 1;
      let kind = null;

      if (free) {
        // Assigning the power for a dot already paid for.
        if (owned.length >= from) fail(400, `Every ${target} dot already has a power.`);
      } else {
        expectLevel(body, to, target);
        kind = disciplineKind(clan, target);
        const otherAtSix = Object.entries(sheet.disciplines).some(([d, v]) => d !== target && num(v) > 5);
        if (to > 6 || (to === 6 && (kind !== 'clan' || otherAtSix))) {
          fail(400, to === 6 && kind === 'clan' && otherAtSix
            ? 'Only one discipline can be raised to 6 dots.'
            : `${target} can only exceed 5 dots as your one in-clan discipline at 6.`);
        }
        // Out-of-clan dots need a Storyteller unlock, except the predator-type discipline.
        if (kind === 'other' && !isAdmin && !isPredatorDiscipline(sheet, clan, target)) {
          const cap = await unlockedTo(target);
          if (cap == null) fail(403, `${target} isn't unlocked for your character. Ask your Storyteller, or send a request from the Disciplines tab.`);
          if (num(cap) < to) fail(403, `Your Storyteller has only unlocked ${target} up to level ${cap}.`);
        }
        sheet.disciplines[target] = to;
      }

      // Every dot comes with one power (the 6th dot buys an extra power from levels 1-5).
      const power = findPower(target, body.powerId || body.powerName);
      if (!power) fail(400, `Pick a ${target} power to go with this dot.`);
      if (owned.some(p => keyOf(p) === power.id.toLowerCase() || keyOf({ name: p.name }) === String(power.name).toLowerCase())) {
        fail(400, `You already have ${power.name}.`);
      }
      if (power.level > Math.min(to, 5)) fail(400, `${power.name} needs ${target} ${power.level}.`);
      if (power.clan && power.clan !== clan) fail(400, `${power.name} is restricted to ${power.clan}.`);
      const unmet = unmetAmalgam(power.amalgam, sheet.disciplines);
      if (unmet.length) fail(400, `${power.name} needs ${unmet.join(', ')}.`);

      sheet.disciplinePowers[target] = [...owned, { level: power.level, id: power.id, name: power.name }]
        .sort((a, b) => num(a.level) - num(b.level));
      const cost = free ? 0 : xpCost({ type, newLevel: to, disciplineKind: kind });
      return { sheet, cost, from, to };
    }

    case 'ritual':
    case 'ceremony': {
      const [path, discipline] = RITUAL_KINDS[type];
      const ritual = CATALOG.rituals[path][target];
      if (!ritual) fail(400, `Unknown ${type}: ${target}`);
      if (ritual.level > num(sheet.disciplines?.[discipline])) fail(400, `${ritual.name} needs ${discipline} ${ritual.level}.`);
      sheet.rituals = { blood_sorcery: [], oblivion: [], ...(sheet.rituals || {}) };
      const known = Array.isArray(sheet.rituals[path]) ? sheet.rituals[path] : [];
      if (known.some(r => keyOf(r) === target.toLowerCase())) fail(400, `You already know ${ritual.name}.`);
      sheet.rituals[path] = [...known, { id: target, name: ritual.name, level: ritual.level }];
      return { sheet, cost: xpCost({ type, ritualLevel: ritual.level }), from: null, to: ritual.level };
    }

    case 'advantage':
    case 'flaw': {
      const isFlaw = type === 'flaw';
      const item = CATALOG.advantages[target];
      if (!item || item.type !== (isFlaw ? 'Flaw' : 'Merit')) fail(400, `Unknown ${isFlaw ? 'flaw' : 'merit'}: ${target}`);
      if (/thin-blood/i.test(item.dots) && clan !== 'Thin-blood') fail(400, 'That is a Thin-blood only advantage.');
      const allowed = allowedDots(item.dots);

      // Only this one advantage's entries may change. They are taken from the
      // patch (the client chose instance / notes); every other entry comes
      // from the stored sheet.
      const lists = isFlaw ? [['advantages', 'flaws']] : [['advantages', 'merits'], [null, 'backgrounds']];
      const read = (s, [parent, key]) => {
        const holder = parent ? s?.[parent] : s;
        return Array.isArray(holder?.[key]) ? holder[key] : [];
      };
      const isTarget = (e) => isSameAdvantage(e, target, item.name);
      let added = 0;
      let delta = 0;
      const alreadyHeld = lists.some(loc => read(sheet, loc).some(isTarget));
      const merged = lists.map((loc) => {
        const stored = read(sheet, loc);
        const storedT = stored.filter(isTarget);
        const patchT = read(patch, loc).filter(isTarget);
        if (patchT.length < storedT.length || patchT.length > storedT.length + 1) {
          fail(400, `Only one ${item.type.toLowerCase()} entry can be added at a time.`);
        }
        patchT.forEach((e, i) => {
          const was = i < storedT.length ? num(storedT[i].dots) : 0;
          const now = num(e?.dots);
          if (now < was) fail(400, 'Buying a merit cannot lower an existing rating.');
          if (now !== was && !allowed.includes(now)) fail(400, `That ${item.type.toLowerCase()} can't be rated ${now}.`);
          if (i >= storedT.length) added += 1;
          delta += now - was;
        });
        // Keep the stored order: non-target entries untouched, target entries replaced in place, new one appended.
        let t = 0;
        const out = stored.map(e => (isTarget(e) ? sanitizeEntry(patchT[t++], target) : e));
        while (t < patchT.length) out.push(sanitizeEntry(patchT[t++], target));
        return [loc, out];
      });
      if (added > 1) fail(400, `Only one ${item.type.toLowerCase()} entry can be added at a time.`);
      if (!isFlaw && added && alreadyHeld && !isRepeatableMerit(target)) {
        fail(400, `You already have ${item.name}; raise its rating instead of adding a second one.`);
      }

      if (isFlaw) {
        if (added !== 1) fail(400, 'Pick the flaw to add.');
      } else if (delta <= 0) {
        fail(400, 'Nothing to buy: the merit rating did not go up.');
      }
      if (!isFlaw && body.dots != null && num(body.dots) !== delta) {
        fail(409, 'Your sheet is out of date. Reload and try again.');
      }

      for (const [[parent, key], list] of merged) {
        if (parent) sheet[parent] = { ...(sheet[parent] || {}), [key]: list };
        else sheet[key] = list;
      }
      return { sheet, cost: isFlaw ? 0 : xpCost({ type: 'advantage', dots: delta }), from: null, to: null };
    }

    case 'ingrained_discipline_flaw': {
      if (!CATALOG.disciplines[target]) fail(400, `Unknown discipline: ${target}`);
      const dots = num(sheet.disciplines?.[target]);
      if (dots < 3) fail(400, `You need at least 3 dots in ${target} to take an Ingrained Discipline Flaw.`);
      const kind = disciplineKind(clan, target);
      if (kind !== 'clan' && clan !== 'Caitiff' && !isAdmin) {
        fail(400, `${target} is not an in-clan discipline for ${clan}. Only in-clan disciplines are eligible.`);
      }
      if (sheet.ingrained_discipline_flaw && sheet.ingrained_discipline_flaw.discipline) {
        fail(400, 'You already have an Ingrained Discipline Flaw.');
      }
      const flawData = INGRAINED_FLAWS[target];
      if (!flawData) fail(400, `No ingrained flaw found for ${target}.`);

      sheet.ingrained_discipline_flaw = {
        discipline: target,
        flaw_name: flawData.name,
        active: true,
        bonus_powers: []
      };
      return { sheet, cost: xpCost({ type }), from: null, to: null };
    }

    case 'ingrained_discipline_power': {
      const flaw = sheet.ingrained_discipline_flaw;
      if (!flaw || !flaw.discipline) {
        fail(400, 'You do not have an Ingrained Discipline Flaw.');
      }
      if (target !== flaw.discipline) {
        fail(400, `Your Ingrained Discipline Flaw is in ${flaw.discipline}, not ${target}.`);
      }
      const discDots = num(sheet.disciplines?.[target]);
      if (discDots < 3) {
        fail(400, `${target} has fewer than 3 dots; your flaw is currently inactive.`);
      }

      const power = findPower(target, body.powerId || body.powerName);
      if (!power) fail(400, `Pick a ${target} power to buy.`);
      if (power.level > Math.min(discDots, 5)) {
        fail(400, `${power.name} needs ${target} ${power.level}.`);
      }
      if (power.clan && power.clan !== clan) {
        fail(400, `${power.name} is restricted to ${power.clan}.`);
      }
      const unmet = unmetAmalgam(power.amalgam, sheet.disciplines);
      if (unmet.length) fail(400, `${power.name} needs ${unmet.join(', ')}.`);

      const ownedMain = cleanPowers(target, sheet.disciplinePowers?.[target]);
      const bonusPowers = Array.isArray(flaw.bonus_powers) ? flaw.bonus_powers : [];
      const alreadyOwned = ownedMain.some(p => keyOf(p) === power.id.toLowerCase() || keyOf({ name: p.name }) === String(power.name).toLowerCase())
        || bonusPowers.some(p => keyOf(p) === power.id.toLowerCase() || keyOf({ name: p.name }) === String(power.name).toLowerCase());
      if (alreadyOwned) {
        fail(400, `You already have ${power.name}.`);
      }

      const currentBonusRanks = bonusPowers.reduce((sum, p) => sum + num(p.level), 0);
      if (currentBonusRanks + power.level > 3) {
        fail(400, `Not enough bonus ranks remaining (have ${3 - currentBonusRanks} of 3 remaining, power is level ${power.level}).`);
      }

      sheet.ingrained_discipline_flaw = {
        ...flaw,
        bonus_powers: [...bonusPowers, { id: power.id, name: power.name, level: power.level }]
          .sort((a, b) => num(a.level) - num(b.level))
      };

      const kind = disciplineKind(clan, target);
      const cost = xpCost({ type, powerLevel: power.level, disciplineKind: kind });
      return { sheet, cost, from: null, to: null };
    }

    default:
      return fail(400, `${type || 'That'} can't be bought with XP here. Ask your Storyteller.`);
  }
}

/** A merit/flaw entry from the client: fixed id, numeric dots, short free-text fields only. */
function sanitizeEntry(e, id) {
  const text = (v, max) => (typeof v === 'string' ? v.slice(0, max) : undefined);
  const out = { id, name: text(e?.name, 120), dots: num(e?.dots) };
  if (e?.from !== undefined) out.from = text(e.from, 40);
  if (e?.instance !== undefined) out.instance = num(e.instance);
  if (e?.notes !== undefined) out.notes = text(e.notes, 5000);
  if (e?.desc !== undefined) out.desc = text(e.desc, 5000);
  return out;
}

/**
 * Runs a purchase for one row of `table` inside a transaction. The row is
 * locked (SELECT ... FOR UPDATE) so two purchases racing each other can't both
 * pass the balance check or overwrite each other's sheet.
 * @returns {Promise<{row:object, cost:number}>}
 */
async function runPurchase({ pool, table, id, body, isAdmin, unlockedTo, logXp = true, actorId = null, chargeDowntime = false }) {
  if (!['characters', 'npcs'].includes(table)) throw new Error('bad table');
  // The downtime check reads settings and the calendar through the shared pool, so it runs before
  // this purchase holds a connection (holding one while waiting on the pool for another can leave
  // every connection waiting). Its count is redone under the row lock below.
  const dtCheck = chargeDowntime && needsDowntime(body) ? await checkSubmission({ characterId: id }) : null;
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [[row]] = await conn.query(`SELECT * FROM ${table} WHERE id=? FOR UPDATE`, [id]);
    if (!row) fail(404, 'Character not found');

    const result = await applyPurchase({ sheet: row.sheet, clan: row.clan, body, isAdmin, unlockedTo: unlockedTo && ((d) => unlockedTo(d, conn)) });
    if (num(row.xp) < result.cost) fail(400, `Not enough XP (need ${result.cost}, have ${num(row.xp)})`);

    // Activated player characters file the training as a downtime action of this cycle, resolved on
    // the spot. Characters not yet activated (still spending their starting XP) and Storytellers skip it.
    // The row lock above serialises this character's purchases, so two can't take the last slot.
    if (dtCheck && parseSheet(row.sheet)?.is_active === true) {
      const isIngrained = body.type === 'ingrained_discipline_flaw';
      const label = body.type === 'blood_potency' ? 'Blood Potency' : (isIngrained ? `Ingrained Flaw (${body.target})` : body.target);
      const [[cnt]] = await conn.query(
        "SELECT COUNT(*) AS c FROM downtimes WHERE character_id=? AND created_at >= ? AND created_at <= ? AND status <> 'rejected'",
        [id, dtCheck.from, dtCheck.to]
      );
      const error = dtCheck.error || (Number(cnt.c) >= ACTIONS_PER_CYCLE ? `Downtime limit reached for this cycle (${ACTIONS_PER_CYCLE}).` : null);
      if (error) fail(400, `${isIngrained ? 'Taking an Ingrained Flaw' : `Raising ${label}`} also needs a downtime action this cycle. ${error}`);
      const what = isIngrained ? `Ingrained Flaw: ${body.target}` : `${label} ${result.from ?? 0} → ${result.to}`;
      const power = body.type === 'discipline' ? findPower(body.target, body.powerId || body.powerName) : null;
      await conn.query(
        `INSERT INTO downtimes (character_id, title, body, status, gm_resolution, resolved_at, is_released)
         VALUES (?, ?, ?, 'resolved', ?, NOW(), 1)`,
        [id, `[XP] Training: ${what}`.slice(0, 140),
          isIngrained
            ? `Acquired Ingrained Discipline Flaw for ${body.target}.`
            : `Trained ${what}${power ? ` (${power.name})` : ''} for ${result.cost} XP.`,
          'Filed automatically with the XP purchase: Attribute, Discipline and Blood Potency dots, as well as Ingrained Discipline Flaws, need a downtime action alongside the XP.']
      );
    }

    const nextSheetJson = JSON.stringify(result.sheet);
    await conn.query(`UPDATE ${table} SET xp = xp - ?, sheet = ? WHERE id=?`, [result.cost, nextSheetJson, id]);
    if (table === 'characters') {
      if (logXp) {
        await conn.query(
          'INSERT INTO xp_log (character_id, action, target, from_level, to_level, cost, payload, actor_id) VALUES (?,?,?,?,?,?,?,?)',
          [id, body.type, body.target || null, result.from, result.to, result.cost,
            JSON.stringify({ disciplineKind: body.disciplineKind, powerId: body.powerId, specialty: body.specialty, by_admin: !!isAdmin }),
            actorId || null]
        );
      }
      try {
        await conn.query(
          'INSERT INTO character_sheet_versions (character_id, editor_id, sheet, change_summary) VALUES (?, ?, ?, ?)',
          [id, actorId || null, nextSheetJson, `XP purchase: ${body.type || 'upgrade'} (${result.cost} XP)`]
        );
      } catch (err) {
        // Non-fatal if table missing
      }
    }
    await conn.commit();

    const [[out]] = await conn.query(`SELECT * FROM ${table} WHERE id=?`, [id]);
    if (out) out.sheet = parseSheet(out.sheet);
    return { row: out, cost: result.cost };
  } catch (e) {
    await conn.rollback().catch(() => {});
    throw e;
  } finally {
    conn.release();
  }
}

module.exports = { findPower, applyPurchase, runPurchase, needsDowntime, PurchaseError, allowedDots, isRepeatableMerit, isSameAdvantage, ATTRIBUTES, SKILLS, CATALOG, INGRAINED_FLAWS };
