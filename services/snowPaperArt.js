// back/services/snowPaperArt.js
//
// The Σοφοκλέους Street Journal's pictures (user 12-21: never AI-generated images). Two kinds:
// - cartoons, hand-written SVG ink with a running cast: the Ventrue broker (pinstripes, monocle,
//   red tie), the ΑΑΔΕ τελώνιο with his 5% tin (he turns up in every one), Santa Caine;
// - archive photos on quiet days, staged with the Haven game's Voxel figures
//   (assets/paper/voxels.json, scripts/bakePaperVoxels.js) and aged: sepia, grain, blur, vignette.
// Plus two spot portraits for the page: κ. Σίγουρος (the tipster) and the τελώνιο.
//
// art(kind, w, h, rnd, str, data) returns SVG content for a w x h box; str() draws text as
// font paths (snowPaper.js canvas, never <text>); data = { up: [{t, chg}], down: [...] } for the boards.
const path = require('path');

const INK = '#1b1611';
const PAPER = '#f2ead8';
const SHADE = '#dccfb3';
const SUIT = '#2e2a26';
const RED = '#a11d1a';
const GREEN = '#1d6b38';
const MOUTH = '#5a1a14';
const TONGUE = '#b9574a';
const GOLD = '#b8892b';
const SKIN = '#efe6d4'; // a vampire's complexion
const VW = 730;
const VH = 330;

// ---------- pens ----------
const P = (d, fill = 'none', sw = 3) => `<path d="${d}" fill="${fill}" stroke="${INK}" stroke-width="${sw}" stroke-linejoin="round" stroke-linecap="round"/>`;
const L = (d, sw = 2.5, color = INK, op = 1) => `<path d="${d}" fill="none" stroke="${color}" stroke-opacity="${op}" stroke-width="${sw}" stroke-linecap="round" stroke-linejoin="round"/>`;
const F = (d, fill, op = 1) => `<path d="${d}" fill="${fill}" fill-opacity="${op}"/>`;
const g = (t, s) => `<g transform="${t}">${s}</g>`;
// an outlined tube through points (arms, legs, sleeves): ink first, colour inside
function limb(pts, w, fill) {
  const d = pts.map(([x, y], i) => `${i ? 'L' : 'M'}${x} ${y}`).join('');
  return `<path d="${d}" fill="none" stroke="${INK}" stroke-width="${w + 5}" stroke-linecap="round" stroke-linejoin="round"/>`
    + `<path d="${d}" fill="none" stroke="${fill}" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round"/>`;
}
const defs = (seed) => `<defs>
  <pattern id="h1" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="6" stroke="${INK}" stroke-width="1.1"/></pattern>
  <pattern id="h2" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(-45)"><line x1="0" y1="0" x2="0" y2="5" stroke="${INK}" stroke-width="1.3"/></pattern>
  <pattern id="hx" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><path d="M0 0V6M0 0H6" stroke="${INK}" stroke-width="1"/></pattern>
  <pattern id="pin" width="7" height="7" patternUnits="userSpaceOnUse"><line x1="3" y1="0" x2="3" y2="7" stroke="${PAPER}" stroke-opacity="0.28" stroke-width="1"/></pattern>
  <pattern id="dots" width="6" height="6" patternUnits="userSpaceOnUse"><circle cx="3" cy="3" r="1.1" fill="${INK}"/></pattern>
  <filter id="rough" x="-2%" y="-2%" width="104%" height="104%"><feTurbulence type="fractalNoise" baseFrequency="0.045" numOctaves="2" seed="${seed}"/><feDisplacementMap in="SourceGraphic" scale="2.6"/></filter>
  <filter id="photo" x="0" y="0" width="100%" height="100%"><feGaussianBlur stdDeviation="0.7"/><feColorMatrix type="matrix" values="0.36 0.55 0.12 0 0.05  0.31 0.49 0.10 0 0.03  0.24 0.38 0.08 0 0.0  0 0 0 1 0"/></filter>
  <filter id="grain" x="0" y="0" width="100%" height="100%"><feTurbulence type="fractalNoise" baseFrequency="0.85" numOctaves="2" seed="${seed}"/><feColorMatrix type="matrix" values="0 0 0 0 0.1  0 0 0 0 0.08  0 0 0 0 0.05  0 0 0 0.7 -0.2"/></filter>
  <radialGradient id="vig" cx="50%" cy="48%" r="70%"><stop offset="55%" stop-color="${INK}" stop-opacity="0"/><stop offset="100%" stop-color="${INK}" stop-opacity="0.85"/></radialGradient>
  <radialGradient id="lamp" cx="50%" cy="0%" r="80%"><stop offset="0" stop-color="#fff6d8" stop-opacity="0.55"/><stop offset="1" stop-color="#fff6d8" stop-opacity="0"/></radialGradient>
</defs>`;

function flakes(rnd, n, { x0 = 0, x1 = VW, y0 = 0, y1 = VH, color = INK, r0 = 1.8, r1 = 4.5 } = {}) {
  let s = '';
  for (let i = 0; i < n; i++) {
    const x = x0 + rnd() * (x1 - x0);
    const y = y0 + rnd() * (y1 - y0);
    const r = r0 + rnd() * (r1 - r0);
    if (r < 2.6) { s += `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${(r * 0.55).toFixed(1)}" fill="${color}"/>`; continue; }
    s += `<path d="M${x - r} ${y}H${x + r}M${x} ${y - r}V${y + r}M${x - r * 0.7} ${y - r * 0.7}L${x + r * 0.7} ${y + r * 0.7}M${x - r * 0.7} ${y + r * 0.7}L${x + r * 0.7} ${y - r * 0.7}" stroke="${color}" stroke-width="1.3" stroke-linecap="round"/>`;
  }
  return s;
}

// ---------- the cast ----------
// The broker's head at (0,0), ~46 px tall. mood: panic | glee | grief | smug.
function brokerHead(mood = 'smug', { monocle = true, windy = false } = {}) {
  let s = '';
  s += P('M-15 -4L-27 -17L-24 -2L-16 6Z', SKIN, 2.6) + P('M15 -4L27 -17L24 -2L16 6Z', SKIN, 2.6); // pointed ears
  s += L('M-22 -10L-19 -2M22 -10L19 -2', 1.4);
  s += P('M-17 -6C-18 -26 18 -26 17 -6C17 7 9 19 0 23C-9 19 -17 7 -17 -6Z', SKIN, 3); // long face, sharp chin
  s += F('M-17 -6C-17 4 -12 14 -4 21C-10 13 -13 3 -12 -6Z', 'url(#h1)', 0.55); // shade on one cheek
  // slicked hair with a widow's peak (blown up on a windy day)
  s += windy
    ? P('M-18 -7C-21 -30 -4 -40 10 -34L6 -40L16 -31L22 -37L19 -25C21 -18 19 -11 18 -7L13 -16C7 -18 3 -15 0 -8C-3 -15 -7 -18 -13 -16Z', INK, 2)
    : P('M-18 -7C-20 -29 20 -29 18 -7L13 -16C7 -18 3 -15 0 -8C-3 -15 -7 -18 -13 -16Z', INK, 2);
  s += L('M-9 -22Q-5 -25 -1 -25.4', 1.6, PAPER, 0.6); // a glint of hair oil
  s += L('M-11 5Q-10 11 -6 13M11 5Q10 11 6 13', 1.6); // hollow cheeks
  s += L('M0 -6Q4 3 1 7Q-1 8 -3 7', 2.2); // long nose
  const eyes = {
    panic: `<circle cx="-7" cy="-4" r="4.6" fill="#fff" stroke="${INK}" stroke-width="2"/><circle cx="7" cy="-4" r="4.6" fill="#fff" stroke="${INK}" stroke-width="2"/><circle cx="-7" cy="-4" r="1.5" fill="${INK}"/><circle cx="7" cy="-4" r="1.5" fill="${INK}"/>`,
    glee: L('M-11 -3Q-7 -8 -3 -3M3 -3Q7 -8 11 -3', 2.4),
    grief: L('M-11 -4Q-7 -1 -3 -4M3 -4Q7 -1 11 -4', 2.4),
    smug: `${L('M-11 -4H-3M3 -4H11', 2.6)}<circle cx="-6" cy="-2.6" r="1.6" fill="${INK}"/><circle cx="8" cy="-2.6" r="1.6" fill="${INK}"/>`,
  }[mood];
  const brows = {
    panic: L('M-12 -11L-3 -14M12 -11L3 -14', 2.6),
    glee: L('M-12 -11Q-7 -15 -3 -11M3 -11Q7 -15 12 -11', 2.4),
    grief: L('M-12 -9L-3 -13M12 -9L3 -13', 2.6),
    smug: L('M-12 -11L-3 -9M3 -12L12 -14', 2.6),
  }[mood];
  const mouth = {
    panic: `${P('M-5.5 8Q0 6 5.5 8Q6.5 14.5 0 16.5Q-6.5 14.5 -5.5 8Z', MOUTH, 1.8)}${F('M-2.6 14.6Q0 12.6 2.6 14.6Q0 16 -2.6 14.6Z', TONGUE)}${F('M-4 8l1.3 3.4l1.3 -3.7ZM1.4 7.7l1.3 3.7l1.3 -3.4Z', '#fff')}`,
    glee: `${P('M-9 8.5Q0 11 9 8.5Q7.5 16.5 0 17Q-7.5 16.5 -9 8.5Z', MOUTH, 1.8)}${F('M-3.5 15.6Q0 13 3.5 15.6Q0 17 -3.5 15.6Z', TONGUE)}${F('M-6 9.2l1.3 3.4l1.3 -3.2ZM3.4 9.4l1.3 3.2l1.3 -3.4Z', '#fff')}`,
    grief: `${L('M-6 14Q0 10 6 14', 2.4)}${F('M-4 12.6l1.2 3.4l1.2 -3.8Z', '#fff')}`,
    smug: `${L('M-6 12Q2 14 8 9', 2.4)}${F('M4 11.6l1.2 3.6l1.2 -4.2Z', '#fff')}`,
  }[mood];
  s += eyes + brows + mouth;
  if (monocle) s += `<circle cx="7" cy="-4" r="6.4" fill="none" stroke="${GOLD}" stroke-width="2.2"/>${L('M13 -2Q18 10 12 22', 1.1, GOLD)}`;
  return s;
}
// A white cartoon glove at (0,0), fingers pointing along +x.
const glove = (open = false) => (open
  ? P('M-6 -6C-2 -9 6 -9 9 -6L14 -9Q17 -8 15 -5L10 -2L15 -1Q17 1 14 3L9 3L13 6Q14 9 10 8L4 6C-2 8 -7 4 -6 -6Z', '#fff', 2.2)
  : P('M-6 -6C0 -9 9 -8 10 -2C11 4 4 8 -2 6C-7 5 -8 -2 -6 -6Z', '#fff', 2.2) + L('M2 -3L8 -2M2 1L8 2', 1.2));
// The broker's torso: collar at (0,0), hips ~62 below. Pinstripe jacket, white shirt, red tie.
function brokerTorso({ tie = 0, tails = 0 } = {}) {
  let s = '';
  if (tails) s += P(`M-14 52L${-22 - tails * 8} ${74 + tails * 4}L-6 60ZM14 52L${22 + tails * 10} ${72 - tails * 6}L6 60Z`, SUIT, 2.6);
  const body = 'M-15 0Q-26 4 -25 22L-20 62L20 62L25 22Q26 4 15 0Z';
  s += P(body, SUIT, 3) + F(body, 'url(#pin)');
  s += P('M-10 0L0 30L10 0Z', '#fff', 2); // shirt
  s += P('M-10 0L-14 10L-4 26L0 30ZM10 0L14 10L4 26L0 30Z', '#25211d', 2); // lapels
  s += P(`M-3 3L3 3L${4 + tie} 20L${tie * 1.4} 28L${-4 + tie} 20Z`, RED, 1.6); // the tie over the lapels: it flies free in the wind
  s += `<circle cx="0" cy="40" r="1.8" fill="${PAPER}"/><circle cx="0" cy="50" r="1.8" fill="${PAPER}"/>`;
  s += F('M8 4Q22 6 20 60L24 60L25 22Q26 4 15 0Z', 'url(#h1)', 0.6);
  s += P('M13 12l7 -2l1 5l-7 1Z', '#fff', 1.4); // pocket square
  return s;
}
// The ΑΑΔΕ τελώνιο at (0,0) = his feet, ~70 px tall: red cap, brown coat, round glasses, the tin.
function taxman({ sign = true, tinUp = false, flip = false } = {}) {
  let s = '';
  s += limb([[-6, -16], [-7, -2]], 6, '#3a2e24') + limb([[6, -16], [7, -2]], 6, '#3a2e24');
  s += P('M-12 -1Q-7 -5 -2 -1L-2 2L-13 2ZM2 -1Q7 -5 12 -1L13 2L2 2Z', INK, 1.6); // boots
  s += P('M-15 -16Q-18 -42 0 -44Q18 -42 15 -16Q0 -12 -15 -16Z', '#6b4a2e', 3); // coat
  s += F('M5 -42Q16 -38 15 -16L9 -15Q12 -30 5 -42Z', 'url(#h1)', 0.6);
  s += L('M0 -42V-15', 1.6) + `<circle cx="-3" cy="-33" r="1.3" fill="${INK}"/><circle cx="-3" cy="-25" r="1.3" fill="${INK}"/>`;
  s += P('M-13 -46C-16 -68 16 -68 13 -46C12 -38 -12 -38 -13 -46Z', SKIN, 2.8); // big round head
  s += P('M-15 -55C-16 -80 10 -84 22 -70L17 -66L14 -57C4 -60 -6 -60 -15 -55Z', RED, 2.6); // knitted cap
  s += L('M-14 -57C-4 -61 6 -61 15 -57', 3.5, '#7d1512') + `<circle cx="23" cy="-71" r="4.5" fill="${PAPER}" stroke="${INK}" stroke-width="2"/>`;
  s += `<circle cx="-5" cy="-48" r="4.2" fill="#fff" stroke="${INK}" stroke-width="1.8"/><circle cx="5" cy="-48" r="4.2" fill="#fff" stroke="${INK}" stroke-width="1.8"/>`;
  s += L('M-1 -48H1', 1.6) + `<circle cx="-4.4" cy="-47.6" r="1.3" fill="${INK}"/><circle cx="5.6" cy="-47.6" r="1.3" fill="${INK}"/>`;
  s += P('M0 -46Q6 -41 0 -39', SKIN, 2) + L('M-4 -40.5H3', 1.8); // nose, flat mouth: he has seen it all
  if (sign) {
    s += L(tinUp ? 'M17 -26L26 -60' : 'M16 -22L17 -64', 3, '#5a3b22');
    s += g(tinUp ? 'translate(26 -60) rotate(16)' : 'translate(17 -64)', P('M-17 -27H17V0H-17Z', '#fff', 2.4));
  }
  s += P('M-26 -20h16v14h-16z', '#8a8d8f', 2.2) + L('M-22 -16h8', 2) + F('M-24 -12h12v3h-12z', RED); // the tin
  s += limb([[-12, -30], [-16, -18]], 5, '#6b4a2e') + `<circle cx="-16" cy="-15" r="3.6" fill="${SKIN}" stroke="${INK}" stroke-width="1.8"/>`;
  if (sign) s += limb([[12, -30], [17, -24]], 5, '#6b4a2e') + `<circle cx="17" cy="-23" r="3.6" fill="${SKIN}" stroke="${INK}" stroke-width="1.8"/>`;
  return flip ? g('scale(-1 1)', s) : s;
}
// The 5% on the taxman's sign (text paths can't be mirrored, so drawn after).
// (x, y) = the bottom centre of the sign board
const taxSign = (str, x, y) => str('5%', x, y - 10, 15, { font: 'black' }) + str('ΑΑΔΕ', x, y - 3, 6.5, { font: 'bold', ls: 0.05 });
// Santa Caine's head at (0,0): a vampire under the beard (pale, pointed ears, red eyes; the moustache hides the fangs).
function santaHead() {
  let s = '';
  s += P('M-16 -2C-22 18 -12 38 0 42C12 38 22 18 16 -2Z', '#fff', 2.6); // the beard
  s += L('M-9 12Q-12 26 -6 34M0 16V38M9 12Q12 26 6 34', 1.2, INK, 0.5);
  s += P('M-15 -8C-16 -26 16 -26 15 -8C15 4 8 10 0 10C-8 10 -15 4 -15 -8Z', SKIN, 2.6);
  s += P('M-14 -2L-25 -12L-17 4Z', SKIN, 2.2) + P('M14 -2L25 -12L17 4Z', SKIN, 2.2);
  s += P('M-12 6Q-6 1 0 6Q6 1 12 6Q6 12 0 9Q-6 12 -12 6Z', '#fff', 2); // moustache
  s += `<circle cx="-6" cy="-7" r="2" fill="${RED}"/><circle cx="6" cy="-7" r="2" fill="${RED}"/>` + L('M-11 -12L-3 -10M11 -12L3 -10', 2.4);
  s += L('M0 -6Q3 0 0 2', 1.8);
  s += P('M-18 -14C-14 -36 14 -40 26 -24L30 -6L24 -4L20 -20C10 -22 -6 -20 -18 -14Z', RED, 2.6); // the cap
  s += P('M-19 -18C-8 -24 8 -24 19 -18L19 -11C8 -16 -8 -16 -19 -11Z', '#fff', 2.2);
  s += `<circle cx="27" cy="-3" r="5.5" fill="#fff" stroke="${INK}" stroke-width="2.2"/>`;
  return s;
}
const bat = (k = 1) => g(`scale(${k})`, P('M0 0C-6 -10 -18 -14 -30 -8C-24 -6 -22 -2 -23 3C-18 -1 -13 -1 -10 3C-7 -1 -3 0 0 4C3 0 7 -1 10 3C13 -1 18 -1 23 3C22 -2 24 -6 30 -8C18 -14 6 -10 0 0Z', INK, 1.5)
  + `<circle cx="-2" cy="-3" r="1" fill="${RED}"/><circle cx="2" cy="-3" r="1" fill="${RED}"/>`);
function puff(x, y, k = 1) {
  const c = [[0, 0, 11], [12, -4, 9], [22, 2, 10], [9, 6, 9], [-10, 4, 8]].map(([dx, dy, r]) => [x + dx * k, y + dy * k, r * k]);
  return c.map(([cx, cy, r]) => `<circle cx="${cx}" cy="${cy}" r="${r + 1.4}" fill="${INK}"/>`).join('')
    + c.map(([cx, cy, r]) => `<circle cx="${cx}" cy="${cy}" r="${r}" fill="${PAPER}"/>`).join('');
}
const paper = (x, y, a, k = 1) => g(`translate(${x} ${y}) rotate(${a}) scale(${k})`, P('M-15 -11H15V11H-15Z', '#fff', 2) + L('M-10 -5H10M-10 0H10M-10 5H3', 1.2) + F('M5 3h6v6h-6z', 'url(#hx)'));
function bubble(x, y, w, h, tx, ty, words, str, size = 22) {
  const cx = x + w / 2;
  const cy = y + h / 2;
  const len = Math.hypot(tx - cx, ty - cy) || 1;
  const [dx, dy] = [(tx - cx) / len, (ty - cy) / len];
  const [bx, by] = [cx + dx * w * 0.3, cy + dy * h * 0.3];
  return P(`M${bx - dy * 11} ${by + dx * 11}Q${(bx + tx) / 2 + dy * 6} ${(by + ty) / 2 - dx * 6} ${tx} ${ty}L${bx + dy * 11} ${by - dx * 11}Z`, '#fff', 2.6)
    + `<ellipse cx="${cx}" cy="${cy}" rx="${w / 2}" ry="${h / 2}" fill="#fff" stroke="${INK}" stroke-width="2.8"/>`
    + str(words, cx, cy + size * 0.36, size, { font: 'black' });
}
// The exchange's ticker board behind the cartoons: real tickers when the page has them.
function board(str, list, up, x, y, w, h) {
  let s = P(`M${x} ${y}H${x + w}V${y + h}H${x}Z`, '#2a2520', 3);
  if (!list.length) return s;
  const rows = 3;
  const cols = 3;
  const cw = (w - 16) / cols;
  const rh = (h - 16) / rows;
  for (let i = 0; i < Math.min(rows * cols, list.length); i++) { // no repeats: empty cells stay dark
    const it = list[i];
    const cx = x + 8 + (i % cols) * cw;
    const cy = y + 8 + Math.floor(i / cols) * rh;
    s += `<rect x="${cx + 2}" y="${cy + 2}" width="${cw - 4}" height="${rh - 4}" fill="#1b1814"/>`;
    s += str(it.t, cx + 8, cy + rh * 0.62, Math.min(15, rh * 0.42), { font: 'cond', align: 'left', fill: '#e9dfc6' });
    s += str(it.v, cx + cw - 8, cy + rh * 0.62, Math.min(15, rh * 0.42), { font: 'cond', align: 'right', fill: it.v.startsWith('+') ? '#5fbf7f' : '#e0574f' });
  }
  return s;
}
// the day's real movers first, then the rest of the board (sorted by move); the sample names only when drawn with no data
const SAMPLE = [['SNOW', 0.12], ['VENT', -0.09], ['C777', 0.07], ['KRNS', -0.05], ['BLOD', 0.04], ['ALTR', -0.03], ['TREM', 0.06], ['NOSF', -0.08], ['GANG', 0.02]].map(([t, chg]) => ({ t, chg }));
const tickers = (data, up) => {
  const pc = (x) => `${x >= 0 ? '+' : '–'}${Math.abs(Math.round(x * 100))}%`;
  const own = (up ? data?.up : data?.down) || [];
  const rest = (data?.board || (data ? [] : SAMPLE)).filter((r) => !own.some((o) => o.t === r.t)).sort((p, q) => (up ? q.chg - p.chg : p.chg - q.chg));
  return [...own, ...rest].slice(0, 9).map((r) => ({ t: r.t, v: pc(r.chg) }));
};
function floor(y, tone = SHADE) {
  let s = `<rect x="0" y="${y}" width="${VW}" height="${VH - y}" fill="${tone}"/>` + L(`M0 ${y}H${VW}`, 3);
  for (let k = 1; k < 5; k++) s += L(`M0 ${y + k * k * 4}H${VW}`, 1, INK, 0.35);
  for (let x = -400; x < VW + 400; x += 70) s += L(`M${VW / 2 + (x - VW / 2) * 0.35} ${y}L${x} ${VH}`, 1, INK, 0.25);
  return s;
}
function wall() {
  let s = `<rect width="${VW}" height="${VH}" fill="${PAPER}"/>`;
  s += `<rect width="${VW}" height="${VH}" fill="url(#h2)" opacity="0.13"/>`;
  for (const x of [26, 704]) { // two columns framing the hall
    s += P(`M${x - 16} 0V280M${x + 16} 0V280`, 'none', 2.6) + `<rect x="${x - 16}" y="0" width="32" height="280" fill="url(#h1)" opacity="0.35"/>`;
    for (let k = -8; k <= 8; k += 8) s += L(`M${x + k} 6V274`, 1, INK, 0.5);
  }
  return s;
}

// ---------- the cartoons ----------
function crash(rnd, str, data) {
  let s = wall();
  const bx = 268;
  const by = 188;
  s += board(str, tickers(data, false), false, 120, 16, 360, 110);
  s += floor(282);
  // the arrow, falling through the floor
  const pts = 'M40 60L150 108L196 84L318 170L372 140L488 248L530 222L600 300';
  s += `<path d="${pts}" fill="none" stroke="${INK}" stroke-width="30" stroke-linejoin="miter"/><path d="${pts}" fill="none" stroke="${RED}" stroke-width="20" stroke-linejoin="miter"/>`;
  s += L('M48 56L150 102L196 78L318 164L372 134L488 242L530 216', 2, '#fff', 0.45);
  s += P('M572 262L634 314L560 318Z', RED, 3);
  // the hole: a jagged break, planks flying, dust
  s += P('M520 300L540 286L566 296L590 280L622 292L648 284L670 300L640 312L600 306L560 314Z', INK, 2.4);
  s += g('translate(512 272) rotate(-30)', P('M0 0h30v7h-30z', SHADE, 2)) + g('translate(664 266) rotate(24)', P('M0 0h26v7h-26z', SHADE, 2));
  s += puff(516, 296, 1.1) + puff(640, 300, 1.2) + puff(586, 316, 0.8);
  s += L('M500 262l-12 -10M512 254l-4 -14M676 258l10 -12M690 270l14 -6', 2);
  s += bubble(30, 170, 170, 64, bx - 26, by - 20, 'ΠΟΥΛΑΤΕ!', str, 24);
  // the taxman, calm, holding the tin under him
  s += g('translate(402 286)', taxman({ sign: true })) + taxSign(str, 419, 222);
  s += P('M300 196h96v24h-60l-10 12l0 -12h-26z', '#fff', 2.2) + str('5%, παρακαλώ.', 348, 213, 12, { font: 'it' });
  s += paper(450, 60, 20) + paper(520, 120, -30) + paper(640, 70, 12, 1.2) + paper(670, 180, -12) + paper(96, 268, 25, 0.9) + paper(90, 120, -18, 0.8);
  // the broker last: he is drawn over everything else
  // the broker, hanging on: arms up to the arrow, coat tails flapping, one shoe gone
  s += limb([[bx - 12, by + 4], [bx - 26, by - 30], [bx - 34, by - 62]], 9, SUIT);
  s += limb([[bx + 12, by + 4], [bx + 30, by - 22], [bx + 38, by - 46]], 9, SUIT);
  s += g(`translate(${bx - 34} ${by - 66}) rotate(-80)`, glove()) + g(`translate(${bx + 39} ${by - 50}) rotate(-70)`, glove());
  s += limb([[bx - 8, by + 58], [bx - 30, by + 78], [bx - 46, by + 70]], 10, SUIT) + limb([[bx + 8, by + 58], [bx + 26, by + 82], [bx + 48, by + 86]], 10, SUIT);
  s += g(`translate(${bx - 52} ${by + 66}) rotate(-30)`, P('M0 0q-14 -2 -14 6q0 5 8 5h12z', INK, 2)); // shoe
  s += `<rect x="${bx + 44}" y="${by + 80}" width="9" height="8" fill="#fff" stroke="${INK}" stroke-width="1.6"/>`; // a sock, the shoe flew off
  s += g('translate(410 92) rotate(30)', P('M0 0q-12 -2 -12 6q0 5 7 5h11z', INK, 2)) + L('M392 86l-10 -6M398 80l-6 -10', 1.6);
  s += g(`translate(${bx} ${by})`, brokerTorso({ tie: 6, tails: 1 }));
  s += g(`translate(${bx + 2} ${by - 22}) rotate(-6)`, brokerHead('panic', { monocle: false, windy: true }));
  s += `<circle cx="${bx + 36}" cy="${by - 6}" r="6" fill="none" stroke="${GOLD}" stroke-width="2.2"/>${L(`M${bx + 16} ${by - 22}Q${bx + 30} ${by - 30} ${bx + 32} ${by - 11}`, 1.1, GOLD)}`; // the monocle, popped
  s += F(`M${bx - 22} ${by - 36}q-3 6 0 8q3 -2 0 -8ZM${bx + 22} ${by - 40}q-3 6 0 8q3 -2 0 -8Z`, '#9cc4e4') + L(`M${bx - 22} ${by - 36}q-3 6 0 8q3 -2 0 -8M${bx + 22} ${by - 40}q-3 6 0 8q3 -2 0 -8`, 1.2);
  return `<g filter="url(#rough)">${s}</g>`;
}

function rally(rnd, str, data) {
  let s = wall();
  const bx = 452;
  const by = 120;
  s += board(str, tickers(data, true), true, 250, 16, 360, 100);
  s += floor(282);
  // the crowd behind the rope, cheering
  for (let i = 0; i < 9; i++) {
    const x = 30 + i * 30 + (i % 2) * 6;
    const y = 270 - (i % 3) * 4;
    s += P(`M${x - 13} 284Q${x - 13} ${y - 12} ${x} ${y - 14}Q${x + 13} ${y - 12} ${x + 13} 284Z`, i % 3 ? SUIT : '#4a3f35', 2.2);
    s += `<circle cx="${x}" cy="${y - 24}" r="9" fill="${SKIN}" stroke="${INK}" stroke-width="2.2"/>` + P(`M${x - 9} ${y - 26}C${x - 9} ${y - 38} ${x + 9} ${y - 38} ${x + 9} ${y - 26}L${x} ${y - 30}Z`, INK, 1.2);
    s += L(`M${x - 4} ${y - 20}Q${x} ${y - 15} ${x + 4} ${y - 20}`, 1.6) + L(`M${x - 10} ${y - 8}L${x - 18} ${y - 34}M${x + 10} ${y - 8}L${x + 18} ${y - 34}`, 5, SUIT);
  }
  s += L('M0 262H300', 3, RED) + `<circle cx="300" cy="262" r="5" fill="${GOLD}" stroke="${INK}" stroke-width="2"/>`;
  // the arrow, surging up like a wave
  const pts = 'M250 320L330 250L370 266L470 170L510 188L650 62';
  s += `<path d="${pts}" fill="none" stroke="${INK}" stroke-width="30"/><path d="${pts}" fill="none" stroke="${GREEN}" stroke-width="20"/>`;
  s += L('M256 312L330 244L370 260L470 164L510 182L640 66', 2, '#fff', 0.45);
  s += P('M618 44L700 30L664 104Z', GREEN, 3);
  s += bubble(226, 128, 176, 56, bx - 20, by - 30, 'ΑΓΟΡΑΖΩ!', str, 24);
  // the taxman hitched a ride on the coat tails
  s += g(`translate(${bx - 58} ${by + 126}) rotate(-26) scale(0.82)`, taxman({ sign: true, tinUp: true }) + taxSign(str, 26, -66));
  for (let i = 0; i < 34; i++) {
    const x = (rnd() * VW).toFixed(0);
    const y = (rnd() * 250).toFixed(0);
    s += `<rect x="${x}" y="${y}" width="5" height="9" transform="rotate(${(rnd() * 180).toFixed(0)} ${x} ${y})" fill="${[GREEN, GOLD, RED, '#fff'][i % 4]}" stroke="${INK}" stroke-width="0.6"/>`;
  }
  // the broker last: he is drawn over everything else
  // the broker surfing it: knees bent, bottle up, tie flying
  s += limb([[bx - 8, by + 58], [bx - 22, by + 72], [bx - 18, by + 92]], 10, SUIT) + limb([[bx + 8, by + 58], [bx + 26, by + 64], [bx + 30, by + 80]], 10, SUIT);
  s += P(`M${bx - 30} ${by + 90}q-2 -8 12 -8h10v8z`, INK, 2) + P(`M${bx + 20} ${by + 78}q-2 -8 12 -8h10v8z`, INK, 2);
  s += limb([[bx - 14, by + 6], [bx - 40, by + 18], [bx - 62, by + 8]], 9, SUIT) + g(`translate(${bx - 66} ${by + 6}) rotate(190)`, glove(true));
  s += g(`translate(${bx} ${by}) rotate(8)`, brokerTorso({ tie: -12, tails: 1.4 }));
  s += limb([[bx + 14, by + 4], [bx + 34, by - 20], [bx + 44, by - 50]], 9, SUIT);
  // the bottle, spraying red
  s += g(`translate(${bx + 46} ${by - 60}) rotate(24)`, P('M-6 -26h12v6l5 8v30h-22v-30l5 -8z', '#2d3b2a', 2.4) + F('M-9 -2h18v12h-18z', GOLD) + L('M-9 -2h18v12h-18z', 1.4) + P('M-6 -30h12v5h-12z', GOLD, 1.6));
  s += g(`translate(${bx + 44} ${by - 46}) rotate(-60)`, glove());
  for (let i = 0; i < 22; i++) {
    const a = -2.2 + rnd() * 1.5;
    const d = 26 + rnd() * 110;
    const r = 1.6 + rnd() * 3.4;
    s += `<circle cx="${(bx + 60 + Math.cos(a) * d).toFixed(1)}" cy="${(by - 96 + Math.sin(a) * d * 0.55).toFixed(1)}" r="${r.toFixed(1)}" fill="${RED}" stroke="${INK}" stroke-width="0.8"/>`;
  }
  s += g(`translate(${bx + 4} ${by - 22}) rotate(10)`, brokerHead('glee'));
  return `<g filter="url(#rough)">${s}</g>`;
}

function bust(rnd, str) {
  let s = `<rect width="${VW}" height="${VH}" fill="#cfc4ad"/>`;
  s += `<rect width="${VW}" height="236" fill="url(#h2)" opacity="0.28"/>`;
  // a grey sky, bare tree, cemetery railings, crows
  s += P('M640 236C636 190 640 150 628 110M632 150L600 120M634 130L668 96M630 176L664 160M628 110L616 80M628 110L644 74', 'none', 5);
  for (let x = 6; x < VW; x += 22) s += L(`M${x} 236V196`, 2.4) + F(`M${x - 4} 198L${x} 188L${x + 4} 198Z`, INK);
  s += L('M0 204H730M0 228H730', 2.4);
  for (const [x, y, k] of [[604, 116, 1], [672, 94, 0.9], [110, 192, 0.8]]) s += g(`translate(${x} ${y}) scale(${k})`, P('M-10 0Q0 -12 10 -2L16 -6L12 2Q4 8 -8 4L-14 6Z', INK, 1) + '<circle cx="8" cy="-4" r="1" fill="#fff"/>');
  s += `<rect x="0" y="236" width="${VW}" height="94" fill="${PAPER}"/>` + L('M0 236H730', 3);
  // the headstone
  s += P('M458 238V172Q458 142 500 142Q542 142 542 172V238Z', '#b9ae98', 3) + '<path d="M458 238V172Q458 142 500 142V238Z" fill="url(#h1)" opacity="0.35"/>';
  s += str('R.I.P.', 500, 176, 15, { font: 'black' }) + str('ΜΕΡΙΣΜΑΤΑ', 500, 194, 9, { font: 'bold' }) + str('2026 – 2026', 500, 208, 9, { font: 'it' });
  // the coffin: a Christmas gift box with a bow, on trestles
  s += L('M226 300v26M412 300v26M214 326h26M400 326h26', 5);
  s += P('M190 238L222 210H420L452 238L420 302H222Z', '#fff', 3) + '<path d="M190 238L222 302H240L212 238Z" fill="url(#h1)" opacity="0.45"/>';
  s += F('M306 210h28v92h-28z', RED) + L('M306 210v92M334 210v92', 2) + L('M190 238H452', 2.4);
  s += P('M320 210C292 168 250 186 280 208ZM320 210C348 168 390 186 360 208Z', RED, 2.6) + `<circle cx="320" cy="208" r="7" fill="${RED}" stroke="${INK}" stroke-width="2.4"/>`;
  s += str('–100%', 262, 280, 22, { font: 'black', fill: RED }) + str('ΑΝΤΙΟ', 380, 278, 16, { font: 'black' });
  s += L('M314 206Q300 196 290 194', 1.6); // the gift tag on the bow
  s += g('translate(290 178) rotate(-8)', P('M0 0H-96V36H0L12 18Z', '#fff', 2.2) + `<circle cx="1" cy="18" r="2.6" fill="${PAPER}" stroke="${INK}" stroke-width="1.4"/>`
    + str('ΤΑ ΚΕΡΔΗ', -48, 16, 12, { font: 'black' }) + str('ΜΑΣ', -48, 31, 12, { font: 'black' }));
  // the taxman, collecting 5% of the wreath
  s += `<circle cx="600" cy="282" r="30" fill="none" stroke="${INK}" stroke-width="16"/><circle cx="600" cy="282" r="30" fill="none" stroke="${GREEN}" stroke-width="11" stroke-dasharray="5 3"/>`;
  for (let a = 0; a < 6.28; a += 0.9) s += `<circle cx="${(600 + Math.cos(a) * 30).toFixed(1)}" cy="${(282 + Math.sin(a) * 30).toFixed(1)}" r="3.4" fill="${RED}" stroke="${INK}" stroke-width="1"/>`;
  s += P('M566 290h68v16h-68z', '#fff', 2) + str('ΟΙ ΜΕΤΟΧΟΙ', 600, 302, 10, { font: 'bold' });
  s += g('translate(676 320) scale(1.12)', taxman({ sign: false, flip: true }));
  s += g('translate(648 262) rotate(-30)', P('M0 -7Q6 0 0 7Q-6 0 0 -7Z', GREEN, 1.4)); // a leaf of the wreath, taxed
  s += flakes(rnd, 46, { y1: 320 });
  // the broker last: he is drawn over everything else
  // the broker in mourning: umbrella, handkerchief, tears like fountains
  const bx = 108;
  const by = 158;
  s += P(`M${bx - 62} ${by - 52}Q${bx} ${by - 112} ${bx + 62} ${by - 52}Q${bx + 42} ${by - 62} ${bx + 21} ${by - 52}Q${bx} ${by - 64} ${bx - 21} ${by - 52}Q${bx - 42} ${by - 62} ${bx - 62} ${by - 52}Z`, INK, 2.4);
  s += L(`M${bx} ${by - 96}V${by + 30}q0 10 -9 8`, 2.6);
  s += P(`M${bx - 30} ${by + 104}Q${bx - 34} ${by + 96} ${bx - 6} ${by + 96}Q${bx + 40} ${by + 94} ${bx + 46} ${by + 102}Q${bx + 40} ${by + 110} ${bx} ${by + 110}Q${bx - 26} ${by + 110} ${bx - 30} ${by + 104}Z`, '#fff', 1.8); // a puddle of tears
  s += limb([[bx - 8, by + 58], [bx - 10, by + 96]], 10, SUIT) + limb([[bx + 8, by + 58], [bx + 10, by + 96]], 10, SUIT);
  s += P(`M${bx - 18} ${by + 100}q0 -8 10 -8h6v8zM${bx + 4} ${by + 100}q0 -8 10 -8h6v8z`, INK, 2);
  s += g(`translate(${bx} ${by})`, brokerTorso({ tie: 0 }));
  s += limb([[bx + 14, by + 6], [bx + 8, by + 30], [bx, by + 30]], 9, SUIT) + g(`translate(${bx + 2} ${by + 30}) rotate(180)`, glove());
  s += limb([[bx - 14, by + 6], [bx - 22, by - 6], [bx - 12, by - 20]], 9, SUIT);
  s += g(`translate(${bx} ${by - 22}) rotate(4)`, brokerHead('grief'));
  s += g(`translate(${bx - 10} ${by - 24}) rotate(-30)`, glove()); // a glove over the eyes
  // tears flying both ways, a puddle at his shoes
  for (const [x, y, a] of [[-26, -30, -30], [-36, -18, -50], [-30, -4, -70], [22, -32, 30], [34, -20, 50], [30, -6, 70], [40, 8, 80]]) {
    s += g(`translate(${bx + x} ${by + y}) rotate(${a})`, P('M0 -6Q-5 2 0 5Q5 2 0 -6Z', '#fff', 1.6));
  }
  return `<g filter="url(#rough)">${s}</g>`;
}

function final(rnd, str) {
  let s = `<rect width="${VW}" height="${VH}" fill="#14110d"/>`;
  for (let i = 0; i < 70; i++) s += `<circle cx="${(rnd() * VW).toFixed(0)}" cy="${(rnd() * 210).toFixed(0)}" r="${(0.5 + rnd() * 1.3).toFixed(1)}" fill="${PAPER}" opacity="${(0.35 + rnd() * 0.6).toFixed(2)}"/>`;
  s += `<circle cx="300" cy="116" r="90" fill="${PAPER}"/>`;
  for (const [x, y, r] of [[326, 90, 15], [268, 144, 10], [340, 150, 7], [280, 96, 6]]) s += `<circle cx="${x}" cy="${y}" r="${r}" fill="${SHADE}"/>`;
  // the Acropolis rock on the left, Lycabettus on the right with its chapel lit
  s += F('M560 300Q620 150 648 132Q676 150 730 262V330H560Z', '#2b261f') + F('M643 132h10v-8l-5 -5l-5 5z', '#efe1b0');
  s += F('M0 276Q24 222 76 214H222Q268 220 300 276Z', '#3b342a');
  s += F('M98 214h108v-6h-108z', '#d9cba9');
  for (let x = 104; x <= 200; x += 9) s += F(`M${x} 208h5v-26h-5z`, '#d9cba9');
  s += F('M96 182L152 164L208 182Z', '#d9cba9') + F('M98 184h108v-4h-108z', '#d9cba9');
  // the city in front: roofs, lit windows
  let roofs = 'M0 330V292';
  for (let x = 0; x <= VW; x += 30 + Math.floor(rnd() * 30)) roofs += `H${x}V${270 + Math.floor(rnd() * 30)}`;
  s += F(`${roofs}H730V330Z`, '#0d0b08');
  for (let i = 0; i < 28; i++) s += `<rect x="${(rnd() * 720).toFixed(0)}" y="${(290 + rnd() * 32).toFixed(0)}" width="5" height="6" fill="#e8c860" opacity="${(0.55 + rnd() * 0.4).toFixed(2)}"/>`;
  // the bats pulling the sleigh across the moon, the reins
  const bats = [[196, 104, 1.2], [246, 74, 1.4], [264, 130, 1.25], [318, 96, 1.4]];
  s += L(bats.map(([x, y]) => `M${x + 4} ${y + 2}Q${(x + 410) / 2} ${y + 40} 414 136`).join(''), 1.3, INK, 0.9);
  for (const [x, y, k] of bats) s += g(`translate(${x} ${y})`, bat(k));
  // the sleigh and Santa Caine, a size up
  const sx = 430;
  const sy = 122;
  let sl = '';
  sl += P(`M${sx - 10} ${sy + 20}h120q22 0 26 -34l14 -4q2 64 -46 66h-104q-16 0 -10 -28z`, RED, 3);
  sl += L(`M${sx - 4} ${sy + 52}h156q20 0 28 -16`, 3.4, GOLD) + L(`M${sx + 10} ${sy + 40}v12M${sx + 120} ${sy + 40}v12`, 2.4, GOLD);
  sl += L(`M${sx} ${sy + 32}Q${sx + 60} ${sy + 22} ${sx + 120} ${sy + 32}`, 1.6, GOLD);
  sl += P(`M${sx + 96} ${sy + 18}C${sx + 92} ${sy - 30} ${sx + 150} ${sy - 30} ${sx + 140} ${sy + 18}Z`, '#6b5233', 2.6) + `<path d="M${sx + 96} ${sy + 18}C${sx + 92} ${sy - 30} ${sx + 150} ${sy - 30} ${sx + 140} ${sy + 18}Z" fill="url(#h1)" opacity="0.4"/>`; // the sack
  sl += g(`translate(${sx + 104} ${sy - 24}) rotate(-12)`, P('M0 0h16v16h-16z', '#fff', 1.8) + F('M6 0h4v16h-4z', RED)) + g(`translate(${sx + 122} ${sy - 30}) rotate(14)`, P('M0 0h14v14h-14z', GOLD, 1.8));
  sl += P(`M${sx + 30} ${sy + 22}Q${sx + 28} ${sy - 18} ${sx + 54} ${sy - 18}Q${sx + 80} ${sy - 18} ${sx + 78} ${sy + 22}Z`, RED, 3); // Santa's body
  sl += L(`M${sx + 30} ${sy + 4}H${sx + 78}`, 6, INK) + P(`M${sx + 50} ${sy}h8v8h-8z`, GOLD, 1.6);
  sl += limb([[sx + 34, sy - 10], [sx + 16, sy - 32], [sx + 10, sy - 52]], 9, RED);
  sl += g(`translate(${sx + 9} ${sy - 56}) rotate(-90)`, glove(true));
  sl += g(`translate(${sx + 54} ${sy - 32}) scale(0.9)`, santaHead());
  // the taxman, hanging off the back with his tin, catching a falling present
  sl += g(`translate(${sx + 176} ${sy + 92}) rotate(14) scale(0.72)`, taxman({ sign: false }));
  sl += L(`M${sx + 166} ${sy + 46}L${sx + 168} ${sy + 60}`, 4, '#6b4a2e');
  s += g(`translate(${sx} ${sy}) scale(1.3) translate(${-sx} ${-sy})`, sl);
  for (const [x, y, a] of [[478, 238, 15], [536, 266, 25], [712, 292, -12]]) {
    s += L(`M${x - 10} ${y - 30}L${x - 4} ${y - 9}M${x + 10} ${y - 30}L${x + 4} ${y - 9}`, 1, PAPER);
    s += P(`M${x - 14} ${y - 30}Q${x} ${y - 44} ${x + 14} ${y - 30}Z`, '#fff', 1.4);
    s += g(`rotate(${a} ${x} ${y})`, P(`M${x - 9} ${y - 9}h18v18h-18z`, '#fff', 1.6) + F(`M${x - 2} ${y - 9}h4v18h-4z`, RED));
  }
  s += flakes(rnd, 54, { color: PAPER, y1: 300 });
  s += str('ΚΑΛΑ ΧΡΙΣΤΟΥΓΕΝΝΑ, ΚΑΙ ΚΑΛΕΣ ΑΠΩΛΕΙΕΣ', 22, VH - 14, 16, { font: 'bold', align: 'left', fill: PAPER, ls: 0.12 });
  return `<g filter="url(#rough)">${s}</g>`;
}

// ---------- the archive photos (the Haven's Voxels) ----------
let VOX = null;
const vox = () => (VOX ||= require(path.join(__dirname, '..', 'assets', 'paper', 'voxels.json')));
// a Voxel standing with its feet at (x, y), k times its pixel size
function voxel(name, x, y, k, d = 0, p = 0) {
  const v = vox()[name];
  const f = v?.f[`d${d}p${p}`] || v?.f[`d${d}p0`] || v?.f.d0p0;
  if (!f) return '';
  return `<image x="${(x - (v.fw * k) / 2).toFixed(1)}" y="${(y - v.ay * k).toFixed(1)}" width="${v.fw * k}" height="${v.fh * k}" href="data:image/png;base64,${f}" style="image-rendering:pixelated"/>`;
}
const CROWD = ['ventrue', 'brujah', 'toreador', 'tremere', 'nosferatu', 'malkavian', 'gangrel', 'lasombra', 'hecata', 'ministry', 'banuhaqim', 'ravnos', 'salubri', 'tzimisce', 'caitiff', 'thinblood', 'koutsavlos', 'hunter', 'priest'];
const shuffle = (a, rnd) => a.map((x) => [rnd(), x]).sort((p, q) => p[0] - q[0]).map(([, x]) => x);
// an old print: sepia, soft, grainy, the corners burnt, a crease, a white border, the archive stamp
function aged(scene, rnd, str, label) {
  return `<g filter="url(#photo)">${scene}</g>`
    + `<rect width="${VW}" height="${VH}" filter="url(#grain)"/>`
    + `<rect width="${VW}" height="${VH}" fill="url(#vig)"/>`
    + `<path d="M0 ${(VH * (0.5 + rnd() * 0.2)).toFixed(0)}L${VW} ${(VH * (0.45 + rnd() * 0.2)).toFixed(0)}" stroke="${PAPER}" stroke-width="1.2" opacity="0.4"/>`
    + `<path d="M${VW - 60} 0L${VW} 50V0Z" fill="${PAPER}" opacity="0.55"/>`
    + `<rect x="5" y="5" width="${VW - 10}" height="${VH - 10}" fill="none" stroke="${PAPER}" stroke-width="10"/>`
    + str(`ΑΡΧΕΙΟ · ${label}`, VW - 26, VH - 20, 12, { font: 'bold', align: 'right', fill: PAPER, ls: 0.2 });
}

function floorPhoto(rnd, str, data) {
  let s = '<rect width="730" height="330" fill="#9d9381"/>';
  s += '<rect x="0" y="238" width="730" height="92" fill="#5d5548"/>';
  for (let k = 0; k < 7; k++) s += `<rect x="0" y="${238 + k * k * 2}" width="730" height="1.4" fill="#3d372f" opacity="0.6"/>`;
  // the chalk board with the board's tickers
  s += '<rect x="130" y="26" width="470" height="150" fill="#2a2823"/><rect x="124" y="20" width="482" height="162" fill="none" stroke="#6a6253" stroke-width="9"/>';
  const ups = tickers(data, true).slice(0, 6);
  const list = [...ups, ...tickers(data, false).filter((r) => !ups.some((u) => u.t === r.t)).slice(0, 6)];
  list.forEach((it, i) => {
    const x = 150 + (i % 4) * 112;
    const y = 58 + Math.floor(i / 4) * 42;
    s += str(it.t, x, y, 17, { font: 'cond', align: 'left', fill: '#e2dccb' }) + str(it.v, x + 96, y, 17, { font: 'cond', align: 'right', fill: '#cfc8b4' });
    s += `<rect x="${x}" y="${y + 8}" width="${(60 + rnd() * 30).toFixed(0)}" height="2" fill="#d9d2c0" opacity="0.35"/>`;
  });
  for (const x of [46, 112, 618, 684]) { // columns
    s += `<rect x="${x - 20}" y="0" width="40" height="244" fill="#cbc2ad"/><rect x="${x - 27}" y="0" width="54" height="14" fill="#d8cfba"/><rect x="${x - 27}" y="234" width="54" height="12" fill="#d8cfba"/>`;
    for (let k = -14; k <= 14; k += 7) s += `<rect x="${x + k}" y="14" width="2" height="220" fill="#8f8673"/>`;
  }
  for (const x of [256, 480]) s += `<rect x="${x - 1}" y="0" width="2" height="16" fill="#2a2823"/><path d="M${x - 16} 28Q${x} 8 ${x + 16} 28Z" fill="#2a2823"/><ellipse cx="${x}" cy="60" rx="80" ry="50" fill="url(#lamp)"/>`;
  // the brokers: a back row facing the board, a front row turned to talk
  const crowd = shuffle(CROWD, rnd);
  for (let i = 0; i < 9; i++) s += voxel(crowd[i], 170 + i * 46 + rnd() * 10, 236, 2.2, 4, rnd() < 0.3 ? 5 : 0);
  for (let i = 0; i < 6; i++) s += voxel(crowd[9 + i], 150 + i * 88 + rnd() * 20, 288, 3, [1, 7, 0][i % 3], rnd() < 0.5 ? 7 : 0);
  s += voxel(crowd[15], 640, 330, 3.8, 7, 7) + voxel(crowd[16], 86, 330, 3.8, 1, 7);
  return aged(s, rnd, str, 'ΣΟΦΟΚΛΕΟΥΣ 10');
}

function kioskPhoto(rnd, str) {
  let s = '<rect width="730" height="330" fill="#1e1c18"/>';
  // a polykatoikia across the street: balconies, shutters, a few lit windows
  for (let f = 0; f < 4; f++) {
    const y = 20 + f * 56;
    s += `<rect x="0" y="${y + 40}" width="730" height="6" fill="#4b463d"/>`;
    for (let x = 30; x < 700; x += 120) s += `<rect x="${x}" y="${y}" width="70" height="38" fill="${rnd() < 0.3 ? '#c9b27a' : '#34302a'}"/><rect x="${x}" y="${y}" width="70" height="38" fill="url(#h2)" opacity="0.25"/>`;
    for (let x = 0; x < 730; x += 10) s += `<rect x="${x}" y="${y + 28}" width="2" height="12" fill="#5e584d"/>`;
  }
  s += '<rect x="0" y="252" width="730" height="78" fill="#6f695e"/><rect x="0" y="248" width="730" height="6" fill="#8b857a"/>';
  s += '<path d="M0 330L730 330L730 300Q360 290 0 306Z" fill="#e8e2d4"/>'; // snow on the pavement
  // the street lamp
  s += '<rect x="76" y="70" width="6" height="190" fill="#2a2620"/><path d="M60 72h38l-6 -12h-26z" fill="#2a2620"/><ellipse cx="79" cy="130" rx="90" ry="110" fill="url(#lamp)"/>';
  // the kiosk: awning, magazines, the fridge, the sign
  const kx = 470;
  s += `<rect x="${kx}" y="120" width="190" height="140" fill="#8d8270"/><rect x="${kx - 14}" y="108" width="218" height="16" fill="#b6ab95"/>`;
  s += `<rect x="${kx - 14}" y="92" width="218" height="18" fill="#d8cfb9"/>`;
  s += str('ΠΕΡΙΠΤΕΡΟ · ΤΥΠΟΣ', kx + 95, 106, 13, { font: 'bold', fill: '#2a2620', ls: 0.1 });
  for (let i = 0; i < 6; i++) s += `<rect x="${kx + 8 + i * 30}" y="130" width="24" height="32" fill="${['#e6dfcf', '#a39883', '#c9bfa8'][i % 3]}"/><rect x="${kx + 10 + i * 30}" y="134" width="20" height="4" fill="#3a352c"/>`;
  s += `<rect x="${kx + 60}" y="172" width="80" height="58" fill="#2b2822"/><rect x="${kx + 150}" y="172" width="34" height="86" fill="#d5d1c6"/>`;
  s += g(`translate(${kx + 80} 252) rotate(-4)`, '<rect x="-66" y="-16" width="132" height="30" fill="#e6dfcf"/>' + str('ΕΞΑΝΤΛΗΘΗΚΕ', 0, 7, 17, { font: 'cond', fill: '#2a2620' }));
  for (let i = 0; i < 5; i++) s += `<rect x="${kx + 6 + i}" y="${250 - i * 4}" width="44" height="4" fill="${i % 2 ? '#cfc6b2' : '#e6dfcf'}"/>`;
  s += voxel('periptero', kx + 100, 236, 2.4, 0, 3);
  // the queue for this paper, in the snow
  const q = shuffle(CROWD, rnd).slice(0, 6);
  q.forEach((n, i) => { s += voxel(n, kx - 40 - i * 62 - rnd() * 10, 300 + (i % 2) * 6, 3.1, 2, i === 0 ? 7 : 0); });
  s += flakes(rnd, 70, { color: '#efe8d8', y1: 320, r0: 1.4, r1: 3.6 });
  return aged(s, rnd, str, 'ΚΥΨΕΛΗ, ΜΕΣΑΝΥΧΤΑ');
}

function vaultPhoto(rnd, str) {
  let s = '<rect width="730" height="330" fill="#6e6656"/>';
  s += '<rect x="0" y="250" width="730" height="80" fill="#4a443a"/>';
  // the vault door, open, and the shelves of snow coins
  s += '<circle cx="610" cy="150" r="112" fill="#3b372f"/><circle cx="610" cy="150" r="96" fill="#8a826f"/><circle cx="610" cy="150" r="80" fill="#a59c86"/>';
  for (let a = 0; a < 6.28; a += 0.785) s += `<rect x="${(606 + Math.cos(a) * 54).toFixed(0)}" y="${(146 + Math.sin(a) * 54).toFixed(0)}" width="10" height="10" fill="#57513f"/>`;
  s += '<circle cx="610" cy="150" r="26" fill="#57513f"/><rect x="606" y="94" width="8" height="112" fill="#57513f"/><rect x="554" y="146" width="112" height="8" fill="#57513f"/>';
  for (let r = 0; r < 4; r++) {
    s += `<rect x="20" y="${54 + r * 52}" width="460" height="7" fill="#3a342b"/>`;
    for (let i = 0; i < 12; i++) {
      const h = 10 + Math.floor(rnd() * 26);
      s += `<rect x="${32 + i * 37}" y="${54 + r * 52 - h}" width="28" height="${h}" fill="#c9b26a"/>`;
      for (let k = 4; k < h; k += 4) s += `<rect x="${32 + i * 37}" y="${54 + r * 52 - k}" width="28" height="1.2" fill="#8c7a42"/>`;
    }
  }
  // the desk, the lamp, the ledger: Scrooge counting, Midas helping
  s += voxel('scrooge', 270, 262, 3.4, 0, 3);
  s += '<rect x="170" y="226" width="250" height="16" fill="#3a2f24"/><rect x="186" y="242" width="12" height="60" fill="#3a2f24"/><rect x="392" y="242" width="12" height="60" fill="#3a2f24"/>';
  s += '<rect x="230" y="212" width="70" height="14" fill="#e6dfcf"/><rect x="264" y="212" width="2" height="14" fill="#6e6656"/>';
  s += '<rect x="352" y="170" width="4" height="56" fill="#2a2620"/><path d="M334 176l22 -14l22 14z" fill="#2a2620"/><ellipse cx="356" cy="210" rx="70" ry="60" fill="url(#lamp)"/>';
  for (let i = 0; i < 5; i++) s += `<ellipse cx="${318 + i * 6}" cy="${222 - i * 3}" rx="9" ry="3" fill="#d8c47c"/>`;
  s += voxel('midas', 476, 318, 3.6, 7, 7) + voxel('telonio', 96, 318, 3.4, 1, 0);
  
  return aged(s, rnd, str, 'ΘΗΣΑΥΡΟΦΥΛΑΚΙΟ');
}

// Σύνταγμα on Christmas Eve: the Parliament lit up, the big tree, Santa Caine handing out presents.
function xmasPhoto(rnd, str) {
  let s = '<rect width="730" height="330" fill="#25221d"/>';
  // the Parliament across the square: a long facade, lit windows, the portico in the middle
  s += '<rect x="0" y="74" width="730" height="150" fill="#8d8572"/><rect x="0" y="64" width="730" height="12" fill="#a39a85"/>';
  for (const wy of [100, 160]) {
    for (let x = 14; x < 730; x += 42) if (x < 250 || x > 470) s += `<rect x="${x}" y="${wy}" width="18" height="34" fill="${rnd() < 0.55 ? '#e8cf8e' : '#3b362e'}"/>`;
  }
  s += '<path d="M252 64L365 26L478 64Z" fill="#a39a85"/><path d="M276 60L365 34L454 60Z" fill="#8d8572"/>';
  for (let x = 266; x <= 454; x += 23.5) s += `<rect x="${x}" y="76" width="12" height="142" fill="#b8af99"/><rect x="${x + 2}" y="76" width="2" height="142" fill="#d2c9b2"/>`;
  s += '<rect x="240" y="216" width="250" height="6" fill="#a39a85"/><rect x="228" y="222" width="274" height="6" fill="#958c77"/>';
  // string lights across the square
  for (const [y0, sag] of [[18, 40], [44, 30]]) {
    s += `<path d="M0 ${y0}Q365 ${y0 + sag * 2} 730 ${y0}" fill="none" stroke="#14120f" stroke-width="1.5"/>`;
    for (let i = 1; i < 24; i++) { const t = i / 24; const x = t * 730; const y = y0 + 4 * sag * t * (1 - t); s += `<circle cx="${x.toFixed(0)}" cy="${(y + 3).toFixed(0)}" r="2.6" fill="#f3e2a4"/>`; }
  }
  // the square, the snow
  s += '<rect x="0" y="228" width="730" height="102" fill="#5d5548"/>';
  s += '<path d="M0 330L730 330L730 292Q360 276 0 298Z" fill="#e8e2d4"/>';
  // the tree: dark tiers, a hundred lights, the star
  const tx = 176;
  s += `<rect x="${tx - 9}" y="246" width="18" height="26" fill="#2a2016"/>`;
  for (let k = 0; k < 5; k++) { const w = 34 + k * 20; const y0 = 60 + k * 36; s += `<path d="M${tx} ${y0}L${tx + w} ${y0 + 58}L${tx - w} ${y0 + 58}Z" fill="${k % 2 ? '#1c261b' : '#222e20'}"/>`; }
  for (let i = 0; i < 90; i++) {
    const y = 74 + rnd() * 176;
    const half = ((y - 60) / 196) * 112;
    s += `<circle cx="${(tx + (rnd() * 2 - 1) * half * 0.9).toFixed(1)}" cy="${y.toFixed(1)}" r="${(1.4 + rnd() * 1.6).toFixed(1)}" fill="#f4e3a1" opacity="${(0.6 + rnd() * 0.4).toFixed(2)}"/>`;
  }
  s += `<path d="M${tx} 34l5 12l13 1l-10 8l3 13l-11 -7l-11 7l3 -13l-10 -8l13 -1z" fill="#f1e4b6"/>`;
  s += `<ellipse cx="${tx}" cy="160" rx="170" ry="150" fill="url(#lamp)"/>`;
  // presents under the tree
  for (const [x, w, h] of [[136, 26, 18], [160, 18, 24], [196, 30, 16], [222, 20, 20]]) s += `<rect x="${x}" y="${272 - h}" width="${w}" height="${h}" fill="#cfc6b2"/><rect x="${x + w / 2 - 2}" y="${272 - h}" width="4" height="${h}" fill="#6e6656"/>`;
  // the crowd: a back row looking at the tree, Santa Caine with his sack, Karagiozis dancing, a snowman, a front row talking
  const crowd = shuffle(CROWD, rnd);
  for (let i = 0; i < 6; i++) s += voxel(crowd[i], 470 + i * 40 + rnd() * 8, 258, 2.0, 4, i % 3 ? 0 : 5);
  s += voxel('snowman', 614, 300, 3.0, 7, 0);
  s += '<path d="M330 304q-26 0 -24 -36q5 -24 26 -26q24 2 26 26q2 36 -28 36z" fill="#4a3f33"/>'; // the sack
  s += voxel('santa', 392, 312, 4.4, 1, 3) + voxel('karagiozis', 516, 308, 3.4, 7, 5);
  s += voxel(crowd[6], 50, 336, 3.8, 1, 7) + voxel(crowd[7], 690, 336, 3.8, 7, 7);
  s += flakes(rnd, 70, { color: '#efe8d8', y1: 320, r0: 1.4, r1: 3.6 });
  return aged(s, rnd, str, 'ΣΥΝΤΑΓΜΑ, ΠΑΡΑΜΟΝΗ');
}

// ---------- spot portraits for the page ----------
// κ. Σίγουρος: bowler hat, moustache, a wink and a thumbs up. Drawn in a 100 x 100 box.
// a round frame: the drawing clipped to the circle, the ink ring on top
const ring = (s) => `<clipPath id="ring"><circle cx="50" cy="50" r="48"/></clipPath><g filter="url(#rough)"><g clip-path="url(#ring)">`
  + `<circle cx="50" cy="50" r="48" fill="${SHADE}"/>${s}</g><circle cx="50" cy="50" r="48" fill="none" stroke="${INK}" stroke-width="2.6"/></g>`;
function sigouros() {
  let s = '<circle cx="50" cy="50" r="48" fill="url(#h2)" opacity="0.25"/>';
  s += P('M16 100Q16 70 50 68Q84 70 84 100Z', '#5b4a3a', 2.6) + P('M40 70L50 86L60 70Z', '#fff', 2) + P('M43 72l7 4l7 -4l-2 8l-5 -3l-5 3z', RED, 1.6);
  s += P('M28 46C26 22 74 22 72 46C72 64 62 74 50 74C38 74 28 64 28 46Z', SKIN, 2.6);
  s += L('M33 44H45', 2.4) + `<circle cx="39" cy="46" r="2" fill="${INK}"/>` + L('M55 46Q61 42 67 46', 2.4); // a wink
  s += L('M33 37L45 39M55 38L67 35', 2.6);
  s += P('M50 48Q55 55 50 58', SKIN, 2);
  s += P('M34 62Q42 55 50 60Q58 55 66 62Q58 66 50 63Q42 66 34 62Z', INK, 1.6); // the moustache
  s += L('M42 67Q50 71 58 66', 2);
  s += P('M22 34Q24 26 50 26Q76 26 78 34Q66 38 50 38Q34 38 22 34Z', INK, 2) + P('M30 30C28 6 72 6 70 30Z', INK, 2) + L('M31 26Q50 22 69 26', 3, '#6a5a4a');
  s += g('translate(84 76) rotate(-20)', P('M-8 -2C-8 -8 4 -8 4 -2L8 -14Q12 -16 12 -10L10 0C10 6 4 8 -4 8C-8 8 -10 4 -8 -2Z', '#fff', 2));
  return ring(s);
}
function taxSpot() {
  return ring('<circle cx="50" cy="50" r="48" fill="url(#h1)" opacity="0.18"/>' + g('translate(52 112) scale(1.3)', taxman({ sign: false })));
}

const SCENES = { crash, rally, bust, final, floor: floorPhoto, kiosk: kioskPhoto, vault: vaultPhoto, xmas: xmasPhoto, sigouros, taxman: taxSpot };
const CARTOONS = ['crash', 'rally', 'bust', 'final'];
const PHOTOS = ['floor', 'kiosk', 'vault', 'xmas']; // one per paper: issue 1, 2, 3 and the Christmas edition
const SPOTS = new Set(['sigouros', 'taxman']);
function art(kind, w, h, rnd, str, data) {
  const scene = SCENES[kind] || floorPhoto;
  const [vw, vh] = SPOTS.has(kind) ? [100, 100] : [VW, VH];
  const seed = Math.floor(rnd() * 999);
  return `<svg width="${w}" height="${h}" viewBox="0 0 ${vw} ${vh}" preserveAspectRatio="xMidYMid slice">${defs(seed)}${scene(rnd, str, data)}</svg>`;
}

module.exports = { art, CARTOONS, PHOTOS, KINDS: [...CARTOONS, ...PHOTOS], SPOTS: [...SPOTS] };
