// tests/retainerDotsMigration.test.js: migration 0111 on the shapes real sheets have.
const { planCharacter } = require('../migrations/list/0111_retainer_dots');
const { retainerDots } = require('../utils/sheet');
const { validateRetainerSheet } = require('../utils/retainerValidation');

const ID = 'backgrounds_retainers__retainers';
const BLANK = { attributes: {}, skills: {}, disciplines: {} };
const BUILT = { attributes: { Wits: 2, Strength: 2 }, skills: {} };
const ch = (id, merits, inPlay = true) => ({ id, inPlay, sheet: JSON.stringify({ advantages: { merits, flaws: [] } }) });
// Applies a plan, checks it leaves nothing uncovered or invalid, and that a second run does nothing.
function run(c, rows) {
  const plan = planCharacter(c, rows);
  const after = rows.map((r) => ({ ...r, ...plan.fill.find((f) => f.id === r.id) }))
    .concat(plan.create.map((n, i) => ({ id: 900 + i, ...n })));
  const sheet = plan.sheet || JSON.parse(c.sheet);
  expect(retainerDots(sheet)).toBeGreaterThanOrEqual(after.reduce((n, r) => n + r.tier, 0));
  for (const r of [...plan.fill, ...plan.create]) expect(validateRetainerSheet(r.tier, r.sheet, false)).toBeNull();
  expect(planCharacter({ ...c, sheet }, after)).toMatchObject({ sheet: null, fill: [], create: [] });
  return { merits: sheet.advantages.merits, rows: after.map((r) => [r.name, r.tier]), plan };
}

describe('0111 retainer dots', () => {
  it('adds the dots of retainers recruited with XP, one entry each', () => {
    const { merits, plan } = run(ch(1, []), [{ id: 1, name: 'A', tier: 1, sheet: BUILT }, { id: 2, name: 'B', tier: 3, sheet: BUILT }]);
    expect(merits.map((m) => [m.id, m.dots])).toEqual([[ID, 3], [ID, 1]]);
    expect(new Set(merits.map((m) => m.instance)).size).toBe(2);
    expect(plan.fill).toEqual([]);
  });

  it('makes a retainer for dots nobody fills, in play only, and knows "Retainer"', () => {
    const c = [{ name: 'Retainer', dots: 2, description: 'x' }, { name: 'Stalkers', dots: 1 }];
    const on = run(ch(1, c), []);
    expect(on.rows).toEqual([['Retainer (unnamed)', 2]]);
    expect(on.merits[0]).toEqual({ id: ID, name: 'Retainers', dots: 2, description: 'x' });
    expect(run(ch(1, c, false), []).rows).toEqual([]);
  });

  it('gives reviewed characters what July lost, and names people from their notes', () => {
    const lost = run(ch(24, [{ name: 'Retainers', dots: 3, description: ' Named Person' }], false),
      [{ id: 6, name: 'Migrated Retainer', tier: 1, sheet: BLANK }]);
    expect(lost.rows).toEqual([['Retainer (unnamed)', 2], ['Named Person', 3]]);
    expect(lost.merits.map((m) => m.dots)).toEqual([3, 2]);
    const paidTwice = run(ch(56, [{ name: 'Retainers', dots: 2 }]), [{ id: 1, name: 'A', tier: 3, sheet: BUILT }]);
    expect(paidTwice.merits.map((m) => m.dots)).toEqual([2, 3]);
  });

  it('drops the reviewed extras when the character has changed since', () => {
    const { merits, plan } = run(ch(56, [{ name: 'Retainers', dots: 3 }]), [{ id: 1, name: 'A', tier: 3, sheet: BUILT }]);
    expect(merits.map((m) => m.dots)).toEqual([3]);
    expect(plan.skippedReview).toBe(true);
  });
});
