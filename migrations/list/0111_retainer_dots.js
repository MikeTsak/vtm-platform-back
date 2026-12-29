// back/migrations/list/0111_retainer_dots.js
// Migration 0111: Retainers dots and personal retainers are one thing again.
//   From now on the dots on the character sheet are the record of what a player
//   owns (services/retainerDots.js). This brings existing data to that rule. No
//   XP moves, nobody loses a dot or a tier. Touches characters.sheet and retainers.
//
// The July script that first made retainer sheets read `rating` where sheets
// store `dots`: every retainer came out Tier 1, blank and called "Migrated
// Retainer", and dots from character creation (no id) were skipped. Later on,
// recruiting with XP left no dots on the sheet.
//
// For every character:
//   1. Retainers entries get the id and the plain name ("Retainer" included).
//   2. Dots are added until they cover the retainers the character has.
//   3. Blank retainers get a valid starter sheet of their tier, marked so the
//      owner can build it their own way once, for free.
//   4. In play, with dots but no retainer at all: one is made, the same way.
// REVIEWED holds what no rule can tell: dots lost in July, or paid for again
// with XP while free ones were there (checked by hand against xp_log, on the
// backup of 2026-12-29). Each line applies only if the character still has the
// dots and tiers it was checked with.
const { log } = require('../../logger');
const { parseSheet, retainerDots } = require('../../utils/sheet');
const { RETAINERS_ID, retainerEntries, addRetainerDots } = require('../../services/retainerDots');

const UNNAMED = 'Retainer (unnamed)';

// dots/tiers: as checked. total: dots owned. blankTier: the July retainer's real
// tier. people: entries whose note names a person become that retainer.
const REVIEWED = {
  14: { dots: 1, tiers: 1, total: 2 },
  18: { dots: 3, tiers: 4, total: 5 },
  24: { dots: 3, tiers: 1, total: 5, blankTier: 2, people: true },
  28: { dots: 0, tiers: 1, total: 3, blankTier: 3 },
  37: { dots: 2, tiers: 0, total: 2, people: true },
  39: { dots: 1, tiers: 1, total: 2, people: true },
  51: { dots: 1, tiers: 1, total: 2 },
  56: { dots: 2, tiers: 3, total: 5 },
};

const ATTRS = ['Stamina', 'Composure', 'Wits', 'Dexterity', 'Resolve', 'Strength', 'Charisma', 'Manipulation', 'Intelligence'];
const SKILLS = ['Drive', 'Awareness', 'Streetwise', 'Etiquette', 'Larceny', 'Persuasion', 'Stealth', 'Insight',
  'Brawl', 'Subterfuge', 'Athletics', 'Technology', 'Firearms', 'Craft'];
const SPREAD = {
  1: [[2, 2], [2, 2, 2, 1, 1, 1, 1, 1]],
  2: [[3, 3, 2, 2, 2], [3, 3, 3, 2, 2, 2, 2, 1, 1, 1, 1, 1]],
  3: [[4, 3, 3, 2, 2], [4, 4, 3, 3, 3, 3, 2, 2, 2, 2, 1, 1, 1, 1]],
};
function starterSheet(tier) {
  const [attrs, skills] = SPREAD[tier];
  return {
    attributes: Object.fromEntries(ATTRS.map((a, i) => [a, attrs[i] || 1])),
    skills: Object.fromEntries(skills.map((v, i) => [SKILLS[i], v])),
    disciplines: {}, advantages: [], flaws: [], isGhoul: false, powers: [],
    starter: true, // the Retainers page offers the owner to build it properly; that save drops the flag
  };
}

const sumTiers = (rows) => rows.reduce((n, r) => n + Number(r.tier), 0);
const isBlank = (r) => !Object.keys(parseSheet(r.sheet).attributes || {}).length;

/**
 * What changes for one character. Pure.
 * @param {{id:number, sheet:any, inPlay:boolean}} ch
 * @param {Array<{id:number, name:string, tier:number, sheet:any}>} rows its personal retainers
 * @returns {{sheet:object|null, fill:Array, create:Array, skippedReview:boolean}} sheet null = unchanged
 */
function planCharacter(ch, rows) {
  const sheet = JSON.parse(JSON.stringify(parseSheet(ch.sheet)));
  const before = JSON.stringify(sheet);
  for (const e of retainerEntries(sheet)) { e.id = RETAINERS_ID; e.name = 'Retainers'; }

  const listed = REVIEWED[ch.id];
  const review = listed && listed.dots === retainerDots(sheet) && listed.tiers === sumTiers(rows) ? listed : null;

  const fill = rows.filter(isBlank).map((r) => {
    const tier = review?.blankTier || Math.min(3, Math.max(1, Number(r.tier) || 1));
    return { id: r.id, from: Number(r.tier), tier, name: r.name === 'Migrated Retainer' ? UNNAMED : r.name, sheet: starterSheet(tier) };
  });
  const tierOf = (r) => fill.find((f) => f.id === r.id)?.tier || Number(r.tier);

  const create = [];
  const make = (name, dots) => {
    const tier = Math.min(3, dots);
    create.push({ name: String(name).slice(0, 100), tier, sheet: starterSheet(tier) });
  };
  if (review?.people) {
    for (const e of retainerEntries(sheet)) if (e.description?.trim()) make(e.description.trim(), Number(e.dots));
  } else if (ch.inPlay && !rows.length && retainerDots(sheet) > 0) {
    make(UNNAMED, retainerDots(sheet));
  }

  // One entry per retainer it is for, so a coterie contribution can take one whole.
  const tiers = [...rows.map(tierOf), ...create.map((c) => c.tier)].sort((a, b) => b - a);
  let missing = Math.max(review?.total || 0, tiers.reduce((a, b) => a + b, 0)) - retainerDots(sheet);
  for (const t of tiers) {
    const n = Math.min(t, missing);
    if (n > 0) { addRetainerDots(sheet, n); missing -= n; }
  }
  if (missing > 0) addRetainerDots(sheet, missing);

  return { sheet: JSON.stringify(sheet) === before ? null : sheet, fill, create, skippedReview: !!listed && !review };
}

module.exports = {
  name: '0111_retainer_dots',
  planCharacter,
  async up(pool) {
    const conn = await pool.getConnection();
    try {
      // One transaction, and a second run finds nothing to do.
      await conn.beginTransaction();
      const [chars] = await conn.query(
        `SELECT id, sheet, (user_id IS NOT NULL AND NOT (COALESCE(is_deceased,0) OR COALESCE(is_left,0) OR COALESCE(is_exiled,0))) AS in_play
           FROM characters WHERE sheet IS NOT NULL ORDER BY id FOR UPDATE`
      );
      const [rows] = await conn.query('SELECT id, character_id, name, tier, sheet FROM retainers WHERE character_id IS NOT NULL ORDER BY id FOR UPDATE');
      for (const ch of chars) {
        const own = rows.filter((r) => r.character_id === ch.id);
        const dots = retainerDots(ch.sheet);
        if (!own.length && !dots) continue;
        const plan = planCharacter({ id: ch.id, sheet: ch.sheet, inPlay: Number(ch.in_play) === 1 }, own);
        if (plan.skippedReview) log.info('0111: character changed since the review, general rules only', { character_id: ch.id });
        if (plan.sheet) await conn.query('UPDATE characters SET sheet=? WHERE id=?', [JSON.stringify(plan.sheet), ch.id]);
        for (const f of plan.fill) {
          await conn.query('UPDATE retainers SET name=?, tier=?, sheet=? WHERE id=?', [f.name, f.tier, JSON.stringify(f.sheet), f.id]);
        }
        for (const c of plan.create) {
          await conn.query('INSERT INTO retainers (character_id, name, tier, sheet, xp) VALUES (?,?,?,?,0)', [ch.id, c.name, c.tier, JSON.stringify(c.sheet)]);
        }
        if (plan.sheet || plan.fill.length || plan.create.length) {
          log.info('0111: retainers aligned', {
            character_id: ch.id, dots_before: dots, dots_after: retainerDots(plan.sheet || ch.sheet),
            filled: plan.fill.map((f) => `${f.id}: T${f.from} to T${f.tier}`), created: plan.create.map((c) => `T${c.tier}`),
          });
        }
      }
      await conn.commit();
    } catch (e) {
      await conn.rollback().catch(() => {});
      throw e;
    } finally {
      conn.release();
    }
  },
};
