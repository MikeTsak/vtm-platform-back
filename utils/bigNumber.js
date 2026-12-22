// utils/bigNumber.js
//
// Snow and grass counts in words: whole numbers up to a million, then "1.23 million" and on through
// every short-scale name up to uncentillion (1e306), which reaches the top of a DOUBLE (1.8e308).
// The browser's copy, with one more decimal, is front/src/components/snowArt.jsx fmtSnow.
const ONES = ['', 'un', 'duo', 'tre', 'quattuor', 'quin', 'sex', 'septen', 'octo', 'novem'];
const TENS = ['dec', 'vigint', 'trigint', 'quadragint', 'quinquagint', 'sexagint', 'septuagint', 'octogint', 'nonagint', 'cent'];
const NAMES = ['million', 'billion', 'trillion', 'quadrillion', 'quintillion', 'sextillion', 'septillion', 'octillion', 'nonillion',
  ...TENS.flatMap((t) => ONES.map((o) => `${o}${t}illion`))].slice(0, 101);
const BIG = NAMES.map((name, i) => [Number(`1e${3 * i + 6}`), name]).reverse();

function big(n) {
  n = Number(n) || 0;
  for (const [v, name] of BIG) if (n >= v) return `${(Math.floor((n / v) * 100) / 100).toLocaleString('en-US')} ${name}`;
  return Math.floor(n).toLocaleString('en-US');
}

module.exports = { big };
