// The Christmas stock market's rules (services/snowMarket.js): no free snow, trades at the board price,
// signals and demand move the fundamental, gifts pay dividends, follow accounts mirror, bankruptcy,
// bonds and insurance, Christmas cashes out.
import { describe, it, expect } from 'vitest';

const M = require('../services/snowMarket');

const T0 = Date.UTC(2026, 11, 21, 18);
const fresh = () => M.newMarket(['Ventrue', 'Gangrel', 'Toreador'], T0, '2026');
const zero = (() => { let k = 0; return () => ((k++ % 2) ? 0.25 : Math.exp(-0.5)); })(); // cos(pi/2) = 0: no noise

describe('snow market rules', () => {
  it('opens a gift company for every clan given and the city companies, at START', () => {
    const m = fresh();
    expect(Object.keys(m.stocks).sort()).toEqual(['ALTR', 'BLOD', 'BOON', 'C777', 'EPKA', 'GANG', 'KRNS', 'KUMU', 'MASQ', 'POST', 'PYTH', 'SKNT', 'SNOW', 'TORE', 'VENT']);
    expect(m.stocks.SNOW).toMatchObject({ kind: 'gen', name: 'Εκχιονιστική Αθηνών Α.Ε.', p: M.START });
    expect(m.stocks.VENT).toMatchObject({ kind: 'clan', name: 'Ventrue Toys Α.Ε.', p: M.START });
    M.addClans(m, ['Brujah', 'Unknown'], T0);
    expect(m.stocks.BRUJ).toBeTruthy();
  });

  it('keeps listed names and gifts in step with the code, and labels a city pulse', () => {
    const m = fresh();
    m.stocks.GANG.name = 'Gangrel Outdoors'; m.stocks.GANG.products = ['Πυξίδα'];
    M.addClans(m, [], T0);
    expect(m.stocks.GANG).toMatchObject({ name: 'Gangrel Φιλοζωική' });
    expect(m.stocks.GANG.products).toContain('Κολάρο με ταυτότητα');
    M.tick(m, T0 + M.TICK_MS, { SNOW: { pulse: 1 } }, null, zero);
    expect(m.stocks.SNOW.why[0]).toMatchObject({ k: 'pulse', label: 'Χιόνι σε όλη την πόλη', up: true });
    expect(m.stocks.SNOW.p).toBeGreaterThan(M.START);
    m.stocks.PRSS = { ...m.stocks.SNOW, t: 'PRSS', kind: 'gen' }; // a city company since dropped, unheld: off the board
    M.addClans(m, [], T0);
    expect(m.stocks.PRSS.delisted).toBe(true);
    expect(M.found(m, 9, 'Zed', { ticker: 'SNOW', name: 'Χιονάκια', product: 'Ψάθα' }, 1e6, 1e9, T0).error).toBeTruthy(); // city tickers are taken
  });

  it('a round trip loses exactly the ΑΑΔΕ\'s two cuts, at any size, and never moves the price', () => {
    for (const size of [100, 1e6, 1e12, 1e26]) {
      const m = fresh();
      const b = M.buy(m, 1, 'Ann', 'VENT', size, size, T0);
      expect(m.stocks.VENT.p).toBe(M.START);
      const s = M.sell(m, 1, 'Ann', 'VENT', 'all', T0);
      expect(s.fill.snow / b.fill.snow).toBeCloseTo((1 - M.SPREAD) ** 2, 9);
      expect(m.pos[1].h.VENT).toBeUndefined();
    }
  });

  it('demand counts players, not snow, and never lifts a stock past the round trip', () => {
    const m = fresh();
    M.buy(m, 1, 'Whale', 'VENT', 1e30, 1e30, T0);
    for (let c = 2; c <= 30; c++) M.buy(m, c, `P${c}`, 'GANG', 1e3, 1e9, T0);
    M.tick(m, T0 + 3 * 3600e3, {}, null, zero);
    expect(m.stocks.GANG.p / M.START).toBeLessThan(Math.exp(M.DEMAND_MAX) + 1e-9);
    expect(m.stocks.GANG.p / M.START - 1).toBeLessThan(1 / (1 - M.SPREAD) ** 2 - 1); // a pump by friends never pays
    expect(m.stocks.VENT.p / M.START - 1).toBeLessThan(m.stocks.GANG.p / M.START - 1); // one whale < many players
    expect(m.stocks.GANG.why.some((w) => w.k === 'demand' && w.up)).toBe(true);
    M.tick(m, T0 + 12 * 3600e3, {}, null, zero); // six hours on, their buys no longer count
    expect(m.stocks.GANG.p).toBeCloseTo(M.START, 0);
  });

  it('splitting orders never makes snow: 100 small buys then one sale, or one buy then 100 small sales', () => {
    const m = fresh();
    let spent = 0;
    for (let i = 0; i < 100; i++) { M.buy(m, 1, 'Ann', 'VENT', 1e5, 1e12, T0); spent += 1e5; }
    const s1 = M.sell(m, 1, 'Ann', 'VENT', 'all', T0);
    expect(s1.fill.snow).toBeLessThan(spent);
    expect(s1.fill.snow).toBeCloseTo((spent * (1 - M.SPREAD)) * (1 - M.SPREAD), -1); // exactly the two spreads
    M.buy(m, 2, 'Bob', 'GANG', 1e7, 1e12, T0);
    let got = 0;
    const q = m.pos[2].h.GANG;
    for (let i = 0; i < 100; i++) got += M.sell(m, 2, 'Bob', 'GANG', q / 100, T0).fill.snow;
    expect(got).toBeLessThan(1e7);
    expect(m.stocks.VENT.p).toBeCloseTo(M.START, 6); // the price is back where it started
  });

  it('ΕΣΠΑ keeps its last 5 moves in a busy feed, and marks the companies it holds', () => {
    const m = fresh();
    for (let i = 0; i < 7; i++) M.buy(m, -3, 'ΕΣΠΑ', 'VENT', 1000 + i, 1e15, T0 + i);
    for (let i = 0; i < 60; i++) M.buy(m, 1, 'Ann', 'GANG', 1000, 1e9, T0 + 100 + i);
    const v = M.view(m, 2, T0 + 1000);
    expect(v.feed.length).toBe(45);
    expect(v.feed.filter((f) => f.name === 'ΕΣΠΑ').map((f) => f.snow)).toEqual([1006, 1005, 1004, 1003, 1002]);
    expect(v.stocks.filter((s) => s.espa).map((s) => s.t)).toEqual(['VENT']);
    M.sell(m, -3, 'ΕΣΠΑ', 'VENT', 'all', T0 + 2000);
    expect(M.view(m, 2, T0 + 3000).stocks.some((s) => s.espa)).toBe(false);
  });

  it('refuses what you do not have and tiny trades', () => {
    const m = fresh();
    expect(M.buy(m, 1, 'Ann', 'VENT', 5000, 4000, T0).error).toBeTruthy();
    expect(M.buy(m, 1, 'Ann', 'VENT', 5, 1e9, T0).error).toBeTruthy();
    expect(M.buy(m, 1, 'Ann', 'NOPE', 5000, 1e9, T0).error).toBeTruthy();
    expect(M.sell(m, 1, 'Ann', 'VENT', 'all', T0).error).toBeTruthy();
  });

  it('signals pull the price toward the fundamental, one step a minute; shocks too', () => {
    const m = fresh();
    M.tick(m, T0 + 60 * 60_000, { VENT: { snow: 1.5, news: 1.5 }, GANG: { messy: -1.5 } }, null, zero);
    expect(m.stocks.VENT.p).toBeGreaterThan(M.START * 1.2);
    expect(m.stocks.GANG.p).toBeLessThan(M.START * 0.95);
    expect(m.stocks.TORE.p).toBeCloseTo(M.START, 0);
    expect(m.stocks.VENT.why[0]).toMatchObject({ up: true });
    expect(m.stocks.GANG.why[0]).toMatchObject({ k: 'hidden', up: false }); // private signals stay unnamed
    M.shock(m, 'TORE', -0.3, 'Σκάνδαλο στα Ateliers', T0 + 3600e3);
    M.tick(m, T0 + 3 * 3600e3, {}, null, zero);
    expect(m.stocks.TORE.p).toBeLessThan(M.START * 0.9);
    expect(m.news[0].text).toBe('Σκάνδαλο στα Ateliers');
  });

  it('a rally gaps the whole board at once and holds: no bounce back to bet on', () => {
    const m = fresh();
    const seq = [0, 0.25]; // the first step's crash check fires, up, halfway between CRASH_MIN and CRASH_MAX
    const rnd = () => (seq.length ? seq.shift() : zero());
    M.tick(m, T0 + 60e3, {}, null, rnd);
    const size = (0.12 + 0.25) / 2;
    expect(m.stocks.VENT.p).toBeCloseTo(100 * (1 + size), 6);
    expect(m.stocks.SNOW.p).toBeCloseTo(100 * (1 + size), 6);
    expect(m.news[0].text).toMatch(/^ΡΑΛΙ.*\+19%/);
    expect(M.headlines(m, T0 + 120e3)[0]).toMatch(/^ΡΑΛΙ/);
    expect(m.events).toEqual([{ ms: T0 + 60e3, t: null, pct: size }]); // kept for the stats page
    M.tick(m, T0 + 3 * 3600e3, {}, null, zero);
    expect(m.stocks.VENT.p).toBeCloseTo(100 * (1 + size), 6); // three hours on, still there
  });

  it('a long absence catches up in at most CATCHUP steps and keeps an hourly chart', () => {
    const m = fresh();
    expect(M.tick(m, T0 + 3 * 864e5, {}, null, zero)).toBe(3 * 1440);
    expect(m.tick_ms).toBe(T0 + 3 * 864e5);
    expect(m.stocks.VENT.h.length).toBeGreaterThan(1);
  });

  it('a rich giver\'s gift pays at most DIV_CAP of the holders\' shares, the rest is gone', () => {
    const m = fresh();
    M.buy(m, 1, 'Ann', 'VENT', 1e6, 1e9, T0);
    const value = m.pos[1].h.VENT * m.stocks.VENT.p;
    M.gift(m, 9, 'Rich', 0, 'VENT', M.CLAN_CO.Ventrue.products[0], null, 1e25, 1e26, {}, T0);
    expect(m.pos[1].owed).toBeCloseTo(M.DIV_CAP * value * (1 - M.SPREAD), 0); // the ΑΑΔΕ takes its 5% of dividends too
  });

  it('a gift pays half its price to the shareholders, pro rata, as owed balance', () => {
    const m = fresh();
    M.buy(m, 1, 'Ann', 'VENT', 3e5, 1e9, T0);
    M.buy(m, 2, 'Bob', 'VENT', 1e5, 1e9, T0);
    const wish = M.wishOf(3, 0, 'Λένα', m);
    const g = M.gift(m, 3, 'Cleo', 0, wish.t, wish.product, wish, 1e4, 1e9, {}, T0);
    expect(g).toMatchObject({ wished: true, pct: M.WISH_PCT, cost: 1e4 * (1 + M.SPREAD), fee: 1e4 * M.SPREAD });
    const owed = m.pos[1].owed + m.pos[2].owed;
    if (wish.t === 'VENT') expect(owed).toBeCloseTo(1e4 * M.DIV_SHARE * (1 - M.SPREAD), 3);
    expect(m.stocks[wish.t].gifts).toBe(1);
    expect(M.gift(m, 3, 'Cleo', 0, wish.t, wish.product, wish, 1e4, 1e9, { 0: {} }, T0).error).toBeTruthy(); // one gift each
    const other = M.gift(m, 3, 'Cleo', 1, 'GANG', 'Κολάρο με ταυτότητα', wish, 1e4, 1e9, {}, T0);
    expect(other.wished).toBe(wish.t === 'GANG' && wish.product === 'Κολάρο με ταυτότητα');
    expect(M.gift(m, 3, 'Cleo', 2, 'GANG', 'Τανκ', wish, 1e4, 1e9, {}, T0).error).toBeTruthy(); // not on sale
    expect(m.pos[3]?.net || 0).toBe(0); // gifts never move anyone's board total
    expect(M.claim(m, 1)).toBeGreaterThanOrEqual(0);
  });

  it('every Touchstone wishes for a real gift, the same one every time', () => {
    const m = fresh();
    const a = M.wishOf(7, 0, 'Μαρία', m);
    expect(M.wishOf(7, 0, 'Μαρία', m)).toEqual(a);
    expect(m.stocks[a.t].products).toContain(a.product);
  });

  it('a follow account mirrors the leader\'s weights and follows every trade', () => {
    const m = fresh();
    M.buy(m, 1, 'Rich', 'VENT', 3e6, 1e12, T0);
    M.buy(m, 1, 'Rich', 'GANG', 1e6, 1e12, T0);
    expect(M.follow(m, 2, 'Poor', 1, 'Rich', 1e4, 5e3, T0).error).toBeTruthy(); // more than you hold
    expect(M.follow(m, 2, 'Poor', 2, 'Poor', 1e4, 1e9, T0).error).toBeTruthy(); // yourself
    expect(M.follow(m, 2, 'Poor', 1, 'Rich', 1e4, 1e9, T0)).toEqual({ ok: true });
    const acc = m.pos[2].follow;
    const v = (t) => acc.h[t] * m.stocks[t].p;
    expect(v('VENT') / (v('VENT') + v('GANG'))).toBeCloseTo(0.75, 1);
    M.sell(m, 1, 'Rich', 'VENT', 'all', T0);
    M.mirror(m, 1);
    expect(acc.h.VENT).toBeUndefined();
    const out = M.unfollow(m, 2, T0);
    expect(out.snow).toBeLessThan(1e4); // the ΑΑΔΕ both ways
    expect(out.net).toBeCloseTo(out.snow - 1e4, 6);
    expect(m.pos[2].follow).toBeNull();
  });

  it('company names: letters only, a unique ticker', () => {
    expect(M.companyInput({ name: 'Elf & Co', product: 'Τρενάκι', ticker: 'elf' })).toMatchObject({ t: 'ELF' });
    expect(M.companyInput({ name: 'Elf', product: 'Τρενάκι', ticker: 'E1' }).error).toBeTruthy();
    expect(M.companyInput({ name: 'Elf \u{1F384}', product: 'Τρενάκι', ticker: 'ELF' }).error).toBeTruthy();
    const m = fresh();
    expect(M.found(m, 1, 'Ann', { name: 'Elf', product: 'Τρενάκι', ticker: 'VENT' }, 1e4, 1e6, T0).error).toBeTruthy(); // a clan's ticker
    expect(M.found(m, 1, 'Ann', { name: 'Elf', product: 'Τρενάκι', ticker: 'ELF' }, 500, 1e6, T0).error).toBeTruthy(); // under 1% of balance
    const f = M.found(m, 1, 'Ann', { name: 'Elf', product: 'Τρενάκι', ticker: 'ELF' }, 1e4, 1e6, T0);
    expect(f).toMatchObject({ t: 'ELF', fee: 1e4 * M.FOUND_FEE });
    expect(m.pos[1].h.ELF).toBeGreaterThan(0);
    expect(M.found(m, 1, 'Ann', { name: 'Elf2', product: 'Τρενάκι', ticker: 'ELFB' }, 1e4, 1e6, T0).error).toBeTruthy(); // one each
  });

  it('Christmas: every share paid at the board price less the ΑΑΔΕ, once', () => {
    const m = fresh();
    M.buy(m, 1, 'Ann', 'VENT', 1e6, 1e9, T0);
    M.buy(m, 2, 'Bob', 'VENT', 1e3, 1e9, T0);
    M.follow(m, 3, 'Cleo', 1, 'Ann', 1e4, 1e9, T0);
    const p = m.stocks.VENT.p;
    const out = M.close(m, T0 + 3600e3);
    expect(out.map((r) => r.c).sort()).toEqual([1, 2, 3]);
    expect(m.stocks.VENT.p).toBe(p); // the final board stays
    const paid = out.reduce((a, r) => a + r.balance, 0);
    expect(paid).toBeLessThan(1e6 + 1e3 + 1e4); // never more than went in (no drift here)
    const ann = out.find((r) => r.c === 1).sold[0];
    const bob = out.find((r) => r.c === 2).sold[0];
    expect(ann.avg).toBeCloseTo(bob.avg, 9); // the same price for every share
    expect(Object.keys(m.pos[1].h)).toEqual([]);
    expect(M.close(m, T0 + 7200e3)).toEqual([]);
    expect(M.buy(m, 1, 'Ann', 'VENT', 1e3, 1e9, T0).error).toBeTruthy();
  });

  it('a pump at the bell pays nobody: buys never move the price', () => {
    const m = fresh();
    M.buy(m, 1, 'Ann', 'GANG', 1e6, 1e12, T0);
    M.buy(m, 2, 'Pump', 'GANG', 5e7, 1e12, T0); // just before the bell
    const out = M.close(m, T0 + 60e3);
    const paid = out.reduce((a, r) => a + r.balance, 0);
    expect(paid).toBeLessThan(1e6 + 5e7);
    expect(out.find((r) => r.c === 2).net).toBeLessThan(0);
  });

  it('bankruptcy: shares wiped, bonds pay RECOVERY, insurance pays its cover; a clan company is relisted', () => {
    const m = fresh();
    const close = T0 + 4 * 864e5;
    M.buy(m, 1, 'Ann', 'GANG', 1e6, 1e9, T0); // shares, uninsured
    M.buy(m, 2, 'Bob', 'GANG', 1e6, 1e9, T0); // shares, insured
    M.bond(m, 3, 'Cleo', 'GANG', 1e6, 1e9, T0); // a bond
    const ins = M.insure(m, 2, 'GANG', 1e9, T0, close);
    expect(ins.cover).toBeCloseTo(1e6 * (1 - M.SPREAD), 3);
    expect(ins.premium).toBeCloseTo(ins.cover * M.INS_BASE * (1 + M.SPREAD), 3); // safe now: the base rate, plus the ΑΑΔΕ
    expect(M.insure(m, 2, 'GANG', 1e9, T0, close).error).toBeTruthy(); // one policy per company
    expect(M.insure(m, 4, 'GANG', 1e9, T0, close).error).toBeTruthy(); // nothing to insure
    M.shock(m, 'GANG', -0.5, 'Σκάνδαλο', T0);
    M.shock(m, 'GANG', -0.5, 'Κι άλλο σκάνδαλο', T0); // two headlines and bad nights: a bankruptcy is rare
    M.tick(m, T0 + 3600e3, { GANG: { messy: -1.5, snow: -1.5 } }, null, zero);
    expect(m.busts.map((b) => b.t)).toEqual(['GANG']);
    expect(m.stocks.GANG).toMatchObject({ busts: 1 }); // relisted at START, then trading on
    expect(m.stocks.GANG.p).toBeGreaterThan(M.BUST_P);
    expect(m.stocks.GANG.delisted).toBeFalsy();
    expect(m.pos[1].h.GANG).toBeUndefined();
    const a = M.settle(m, 1);
    expect(a).toMatchObject({ snow: 0, net: -1e6 }); // the whole stake, on the board
    const b = M.settle(m, 2);
    expect(b.snow).toBeCloseTo(ins.cover * (1 - M.SPREAD), 3); // the insured price, less the ΑΑΔΕ
    const c = M.settle(m, 3);
    const princ = 1e6 * (1 - M.SPREAD); // the ΑΑΔΕ took its cut when the bond was bought
    expect(c.snow).toBeCloseTo(princ * M.RECOVERY * (1 - M.SPREAD), 3);
    expect(c.net).toBeCloseTo(c.snow - 1e6, 3);
    expect(M.settle(m, 3).items).toEqual([]); // once
    expect(m.news[0].text).toMatch(/^ΠΤΩΧΕΥΣΗ/);
    expect(M.headlines(m, T0 + 4 * 3600e3)[0]).toMatch(/ΠΤΩΧΕΥΣΗ.*Gangrel/);
    // a player company leaves the board
    M.found(m, 5, 'Dan', { name: 'Ξωτικά', ticker: 'ELF', product: 'Τρενάκι' }, 1e4, 1e6, T0);
    expect(M.bankrupt(m, 'ELF', T0 + 5 * 3600e3)).toBe(true);
    expect(m.stocks.ELF.delisted).toBe(true);
  });

  it('bonds: a fixed daily rate, higher near bust; the ΑΑΔΕ takes 5% going in and 5% coming out', () => {
    const m = fresh();
    expect(M.bondRate(m.stocks.VENT)).toBeCloseTo(M.BOND_DAY, 9);
    m.stocks.GANG.p = 50;
    expect(M.bondRate(m.stocks.GANG)).toBeGreaterThan(M.BOND_DAY + M.BOND_RISK_DAY * 0.7);
    // a risky bond, insured, never beats a safe bond: the premium outruns the extra interest
    const days = 4;
    const extra = (M.bondRate(m.stocks.GANG) - M.BOND_DAY) * days;
    expect(M.premiumOf(m.stocks.GANG, 1, T0, T0 + days * 864e5)).toBeGreaterThan(extra);
    const b = M.bond(m, 1, 'Ann', 'VENT', 1e6, 1e9, T0).bond;
    expect(M.bond(m, 1, 'Ann', 'VENT', 1e10, 1e9, T0).error).toBeTruthy();
    const early = M.redeem(m, 1, b.id, T0 + 864e5);
    expect(early.snow).toBeCloseTo(1e6 * (1 - M.SPREAD) * (1 + M.BOND_DAY) * (1 - M.SPREAD), 3); // 5% in, 5% out
    M.bond(m, 2, 'Bob', 'VENT', 1e6, 1e9, T0);
    expect(M.held(m)).toBe(true);
    const out = M.close(m, T0 + 2 * 864e5);
    expect(out.find((r) => r.c === 2).balance).toBeCloseTo(1e6 * (1 - M.SPREAD) * (1 + 2 * M.BOND_DAY) * (1 - M.SPREAD), 3);
    expect(M.held(m)).toBe(false);
  });

  it('the ΑΑΔΕ takes its 5% of every transaction, whichever way the snow moves', () => {
    const m = fresh();
    const cut = (fn, gross) => { const a0 = m.aade || 0; fn(); expect((m.aade || 0) - a0).toBeCloseTo(gross * M.SPREAD, 3); };
    cut(() => M.buy(m, 1, 'Ann', 'VENT', 1e6, 1e9, T0), 1e6);
    const q = m.pos[1].h.VENT;
    cut(() => M.sell(m, 1, 'Ann', 'VENT', q / 2, T0), (q / 2) * m.stocks.VENT.p);
    cut(() => M.found(m, 2, 'Bob', { name: 'Ξωτικά', ticker: 'ELF', product: 'Τρενάκι' }, 1e5, 1e6, T0), 1e5);
    expect(m.pos[2].h.ELF).toBeCloseTo((1e5 * (1 - M.SPREAD)) / M.START, 6);
    cut(() => M.follow(m, 3, 'Cleo', 1, 'Ann', 1e5, 1e9, T0), 1e5); // the account buys Ann's portfolio
    cut(() => M.unfollow(m, 3, T0), m.pos[3].follow.h.VENT * m.stocks.VENT.p);
    const b = M.bond(m, 4, 'Dan', 'GANG', 1e6, 1e9, T0).bond;
    expect(b.principal).toBeCloseTo(1e6 * (1 - M.SPREAD), 3);
    cut(() => M.redeem(m, 4, b.id, T0), b.principal);
    const prem = M.premiumOf(m.stocks.VENT, q / 2 * m.stocks.VENT.p, T0, T0 + 864e5);
    cut(() => M.insure(m, 1, 'VENT', 1e9, T0, T0 + 864e5), prem);
    const left = m.pos[1].h.VENT * m.stocks.VENT.p;
    cut(() => M.bankrupt(m, 'VENT', T0), left); // the insurance payout (the shares themselves pay nothing)
    M.buy(m, 1, 'Ann', 'GANG', 1e6, 1e9, T0);
    cut(() => M.close(m, T0), m.pos[1].h.GANG * m.stocks.GANG.p + m.pos[2].h.ELF * m.stocks.ELF.p);
  });

  it('nothing left inside: held() tells the admin whether the market may be hidden', () => {
    const m = fresh();
    expect(M.held(m)).toBe(false);
    M.buy(m, 1, 'Ann', 'VENT', 1e4, 1e9, T0);
    expect(M.held(m)).toBe(true);
    M.close(m, T0);
    expect(M.held(m)).toBe(false);
  });

  it('the view hides unnamed (hidden) players and keeps owed snow private', () => {
    const m = fresh();
    M.buy(m, 1, 'Ann', 'VENT', 1e4, 1e9, T0);
    M.buy(m, 9, '', 'VENT', 1e4, 1e9, T0);
    const v = M.view(m, 2, T0, { balance: 1e6 });
    expect(v.board.map((b) => b.name)).toEqual(['Ann']);
    expect(v.feed.every((f) => f.name)).toBe(true);
    expect(v.mine).toMatchObject({ h: [], owed: 0 });
    expect(M.view(m, 9, T0).board.some((b) => b.me)).toBe(true);
  });
});
