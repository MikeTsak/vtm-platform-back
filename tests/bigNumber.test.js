// tests/bigNumber.test.js — every power of a thousand a DOUBLE can hold has its own name
const { big } = require('../utils/bigNumber');

it('names numbers all the way up to the storage limit', () => {
  const want = { 999999: '999,999', 1e6: '1 million', 1.239e27: '1.23 octillion', 1e33: '1 decillion', 1e36: '1 undecillion', 1e45: '1 quattuordecillion',
    1e60: '1 novemdecillion', 1e63: '1 vigintillion', 1e66: '1 unvigintillion', 1e93: '1 trigintillion', 1e303: '1 centillion' };
  for (const [n, s] of Object.entries(want)) expect(big(n)).toBe(s);
  expect(big(Number.MAX_VALUE)).toBe('179.76 uncentillion');
  const names = Array.from({ length: 101 }, (_, i) => big(`1e${3 * i + 6}`));
  expect(new Set(names).size).toBe(101);
  for (const s of names) expect(s).toMatch(/^1 [a-z]+illion$/);
});
