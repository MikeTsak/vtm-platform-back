// scripts/elysium_sim.js: a weekend of the Haven, played by a sensible player, to tune the
// numbers in services/snowElysium.js. Not part of the app.
//   node scripts/elysium_sim.js [hours=50] [checkEveryMin=20] [share=0.05]
// The player looks in every few minutes while awake (sleeps 01:00-09:00): collects every room,
// takes the gate's visitor, hires when it can, puts idle residents where they are most needed,
// unlocks and builds as soon as it can afford to, upgrades the snow machines. Prints the hours.
const e = require('../services/snowElysium');

const HOURS = Number(process.argv[2]) || 50;
const EVERY = (Number(process.argv[3]) || 20) * 60e3;
const SHARE = Number(process.argv[4]) || e.FOUND_SHARE;
const S = 1e6;
let wallet = S / SHARE; // the rest of the player's snow
const t0 = Date.UTC(2026, 11, 18, 15); // Fri 17:00 Athens
const strike = { open_ms: t0, from_ms: t0 + 24 * 3600e3, until_ms: t0 + 31 * 3600e3, close_ms: t0 + HOURS * 3600e3, pay: 0.4 };
const ely = e.emptyHouse(S, t0, 'sim');
let made = 0;
let spentStart = 0;
const athensHour = (t) => new Date(t + 2 * 3600e3).getUTCHours();

const pay = (r) => { if (r.ok) { wallet -= (r.fee || r.cost || 0); } return r; };
const NEED_ORDER = ['water', 'food', 'power', 'fuel', 'blood'];

function placeIdle(now) {
  const d = e.describe(ely, false, now, e.momentAt(strike, now));
  const idle = Object.entries(d.who).filter(([, w]) => !w.r).map(([id]) => id);
  for (const id of idle) {
    const c = e.BY_ID.get(id);
    // the most needed supply first: the one with the lowest hours left
    const hoursLeft = (k) => (d.flow[k] >= 0 ? 1e9 : d.res[k] / -d.flow[k]);
    const wanted = NEED_ORDER.filter((k) => d.rooms.some((r) => r.makes === k)).sort((a, b) => hoursLeft(a) - hoursLeft(b));
    const order = [...wanted.filter((k) => hoursLeft(k) < 6), 'snow', ...wanted];
    let placed = false;
    for (const k of order) {
      const rooms = d.rooms.filter((r) => (r.makes === k || (k === 'snow' && r.type === 'lab')) && r.ids.length < r.seats && e.allowed(c, r.type))
        .sort((a, b) => a.ids.length - b.ids.length);
      for (const r of rooms) {
        if (e.assign(ely, id, r.id).ok) { r.ids.push(id); placed = true; break; }
      }
      if (placed) break;
    }
  }
}

function freeSlot() {
  for (let f = 0; f < e.HAVEN[ely.haven].floors; f += 1) {
    if (f > 0 && !ely.rooms.some((r) => r.f === f - 1)) return null;
    for (let x = 0; x < 3; x += 1) if (!ely.rooms.some((r) => r.f === f && x >= r.x && x < r.x + r.w)) return [f, x];
  }
  return null;
}

function play(now) {
  const at = e.momentAt(strike, now);
  // collect
  for (const r of ely.rooms) {
    const c = e.collect(ely, r.id, now);
    if (c.ok && c.snow) { wallet += c.snow; made += c.snow; }
  }
  for (let i = 0; i < e.daily(ely, now).goals.length; i += 1) { const c = e.claim(ely, i, now); if (c.ok) { wallet += c.snow; made += c.snow; } }
  // gate, then hire the cheapest welcome face if there is a bed
  if (ely.gate.id && now < ely.gate.until) pay(e.admit(ely, ely.gate.id, wallet, false, now, true));
  // unlock in order, as soon as allowed
  pay(e.raiseHaven(ely, wallet * 0.4 > (e.HAVEN[ely.haven + 1]?.cost || 0) * S / 1000 ? wallet : 0));
  for (const t of ['fuel', 'machine', 'security', 'watchmen', 'blood', 'storage', 'location', 'lab', 'nuclear', 'magic']) {
    if (!ely.unlocked.includes(t)) { pay(e.unlock(ely, t, wallet)); }
  }
  // build: a dorm when full, a machine when there is fuel, more producers when a supply runs down
  const d = e.describe(ely, false, now, at);
  const want = [];
  if (d.pop >= d.beds - 1) want.push('dorm');
  const has = (t) => ely.rooms.some((r) => r.type === t);
  for (const t of ['fuel', 'machine', 'blood']) if (ely.unlocked.includes(t) && !has(t)) want.push(t);
  // another producer only when the ones standing are fully staffed and still fall short
  const full = (t) => d.rooms.filter((r) => r.type === t).every((r) => r.ids.length >= r.seats);
  // the first producer of a supply that runs down comes before anything else
  for (const k of NEED_ORDER) if (d.flow[k] < 0 && !has(k) && ely.unlocked.includes(k)) want.unshift(k);
  for (const k of NEED_ORDER) if (d.flow[k] < 0 && has(k) && full(k)) want.push(k);
  const seatsFree = d.rooms.reduce((s, r) => s + Math.max(0, r.seats - r.ids.length), 0);
  const idle = Object.values(d.who).filter((w) => !w.r).length;
  if (idle > seatsFree && ely.unlocked.includes('machine') && full('machine')) want.push('machine');
  if (ely.unlocked.includes('magic') && countType('magic') < 2) want.push('magic');
  if (ely.unlocked.includes('nuclear') && countType('nuclear') < 1) want.push('nuclear');
  for (const t of ['security', 'watchmen', 'location', 'lab']) if (ely.unlocked.includes(t) && !has(t)) want.push(t);
  for (const t of want) {
    const slot = freeSlot();
    if (!slot) break;
    if (!ely.unlocked.includes(t)) continue;
    if (e.buildCost(ely, t) > wallet * 0.5) continue;
    pay(e.build(ely, t, slot[0], slot[1], wallet, now));
  }
  // merge, then upgrade the machines when cheap enough
  for (const r of [...ely.rooms]) if (ely.rooms.includes(r)) e.merge(ely, r.id, now);
  for (const r of ely.rooms) {
    if (r.type !== 'machine' && r.type !== 'magic') continue;
    const c = e.upgradeCost(ely, r);
    if (c != null && c < wallet * 0.2) pay(e.upgrade(ely, r.id, wallet, now));
  }
  // hire by name when there are beds and the gate is slow
  const free = e.beds(ely) - e.pop(ely);
  if (free > 1) {
    const cands = e.CREATURES.filter((c) => !ely.who[c.id]).sort((a, b) => e.feeOf(ely, a.id, false) - e.feeOf(ely, b.id, false));
    for (const c of cands.slice(0, 20)) { if (pay(e.admit(ely, c.id, wallet, false, now)).ok) break; }
  }
  placeIdle(now);
}
const countType = (t) => ely.rooms.filter((r) => r.type === t).length;

let leaves = 0;
let incidents = 0;
spentStart = wallet;
for (let now = t0; now <= strike.close_ms; now += EVERY) {
  const before = ely.news.length ? ely.news[0] : null;
  e.settle(ely, now, strike);
  for (const n of ely.news) { if (n === before) break; if (n.k === 'leave') leaves += 1; if (n.k === 'inc') incidents += 1; }
  const h = athensHour(now);
  const awake = !(h >= 1 && h < 9);
  if (awake) {
    play(now);
    for (const r of ely.rooms) if (r.inc) e.fight(ely, r.id, 200, now + 60e3); // a minute of tapping
  }
  if ((now - t0) % (5 * 3600e3) === 0) {
    const d = e.describe(ely, false, now, e.momentAt(strike, now));
    const res = Object.entries(d.res).map(([k, v]) => `${k} ${Math.round(v)}${d.flow[k] >= 0 ? '+' : ''}${d.flow[k].toFixed(1)}`).join(' | ');
    console.log(`${String((now - t0) / 3600e3).padStart(3)}h pop ${d.pop}/${d.beds} rooms ${ely.rooms.length} spent ${(ely.spent / S).toFixed(2)}S made ${(made / S).toFixed(2)}S  ${res}`);
  }
}
console.log(`\nafter ${HOURS} h: made ${(made / S).toFixed(2)} S, spent ${(ely.spent / S).toFixed(2)} S, net ${((made - ely.spent) / S).toFixed(2)} S; residents ${e.pop(ely)}, left ${leaves}, incidents ${incidents}; wallet ${(wallet / S).toFixed(2)} S (from ${(spentStart / S).toFixed(2)})`);
console.log('unlocked', ely.unlocked.join(' '));
console.log('haven', ely.haven);
console.log('rooms', ely.rooms.map((r) => `${r.type}${r.w > 1 ? `x${r.w}` : ''}L${r.lvl}`).join(' '));
