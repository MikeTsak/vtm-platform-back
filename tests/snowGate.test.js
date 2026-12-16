// tests/snowGate.test.js — the gate's pure rules.
const gate = require('../services/snowGate');

describe('Η Πύλη του Ηλυσίου rules', () => {
  it('the same seed builds the same queue; harder tiers are longer with a bigger ledger', () => {
    expect(gate.build(2, 7)).toEqual(gate.build(2, 7));
    expect(gate.build(2, 7)).not.toEqual(gate.build(2, 8));
    expect(gate.build(9, 1)).toBeNull();
    const easy = gate.build(0, 5);
    const hard = gate.build(4, 5);
    expect(hard.queue.length).toBeGreaterThan(easy.queue.length);
    expect(hard.ledger.length).toBeGreaterThan(easy.ledger.length);
    expect(gate.TIERS[4].secs).toBeLessThan(gate.TIERS[0].secs);
  });

  it('a card is forged exactly when it breaks a rule, and the player is never told which', () => {
    for (let seed = 1; seed <= 60; seed += 1) {
      for (const tier of gate.TIERS) {
        const b = gate.build(tier.id, seed);
        const byName = new Map(b.ledger.map((m) => [m.name, m]));
        b.queue.forEach((c) => {
          const m = byName.get(c.name);
          const expired = /^(11|09|06)\/2026$|^12\/2025$/.test(c.expiry);
          const broken = !m || m.trade !== c.trade || m.no !== c.no || c.stamp !== b.stamp.id || expired;
          expect(c.forged).toBe(broken);
        });
        expect(b.queue.some((c) => c.forged)).toBe(true);
        expect(b.queue.some((c) => !c.forged)).toBe(true);
        for (const card of gate.publicRound(b).cards) expect(card).not.toHaveProperty('forged');
      }
    }
  });

  it('the Καληφώνη joke: the other one is never in the ledger, and she is turned away', () => {
    let seen = 0;
    for (let seed = 1; seed <= 200; seed += 1) {
      const b = gate.build(2, seed);
      const other = b.queue.find((c) => c.name === 'Κασσιφώνη Καληφώνη');
      if (!other) continue;
      seen += 1;
      expect(other.forged).toBe(true);
      expect(b.ledger.some((m) => m.name === 'Γαριφαλιά Καληφώνη')).toBe(true);
      expect(b.ledger.some((m) => m.name === 'Κασσιφώνη Καληφώνη')).toBe(false);
    }
    expect(seen).toBeGreaterThan(20);
  });

  it('judging: the right decisions score 0 mistakes; skipped, wrong and too-fast ones are mistakes', () => {
    const b = gate.build(1, 11);
    const right = b.queue.map((c) => (c.forged ? 'out' : 'in'));
    expect(gate.judge(b, right, 1e6)).toMatchObject({ mistakes: 0, correct: b.queue.length });
    const flipped = right.map((d, i) => (i === 0 ? (d === 'in' ? 'out' : 'in') : d));
    const one = gate.judge(b, flipped, 1e6);
    expect(one.mistakes).toBe(1);
    expect(one.wrong[0]).toMatchObject({ i: 0 });
    expect(gate.judge(b, [...right.slice(0, 3), null, ...right.slice(4)], 1e6).mistakes).toBe(1); // timed out
    expect(gate.judge(b, right, 0).mistakes).toBe(b.queue.length); // a report from the future
    expect(gate.judge(b, right, 3500).correct).toBe(3); // only three cards could have been checked
    expect(gate.judge(b, 'junk', 1e6).mistakes).toBe(b.queue.length);
  });

  it('pays by mistakes, a bigger tier boosting only the profit', () => {
    expect([0, 1, 2, 3, 4, 9].map((m) => gate.payout(1000, m, 0))).toEqual([2200, 1400, 1000, 500, 0, 0]);
    expect(gate.payout(1000, 2, 4)).toBe(1000); // the stake back isn't boosted
    expect(gate.payout(1000, 3, 4)).toBe(500);
    expect(gate.payout(1000, 0, 4)).toBe(1000 + 1200 * 2);
    expect(gate.payout(1000, 1, 3)).toBeGreaterThan(gate.payout(1000, 1, 0));
  });
});
