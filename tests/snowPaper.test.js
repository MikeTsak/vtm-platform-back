// Σοφοκλέους Street Journal (services/snowPaper.js): the day's window in Athens time, hidden
// players never printed, bankruptcies kept out of the gainers, every glyph drawable, and the
// AI only ever rewriting prose.
import { describe, it, expect } from 'vitest';

const P = require('../services/snowPaper');
const M = require('../services/snowMarket');

const H = 3600e3;
const OPEN = Date.UTC(2026, 11, 20, 22); // 21/12 00:00 in Athens
const CUT = Date.UTC(2026, 11, 21, 22); // 22/12 00:00 in Athens

function market() {
  const m = M.newMarket(['Ventrue', 'Gangrel', 'Toreador'], OPEN, '2026');
  m.tick_ms = CUT + 2 * H;
  const path = (st, pts) => { st.h = pts; st.p = pts.at(-1)[1]; };
  path(m.stocks.VENT, [[OPEN, 100], [OPEN + 6 * H, 120], [CUT, 150], [CUT + H, 999]]); // +50% by midnight; 999 is tomorrow
  path(m.stocks.GANG, [[OPEN, 100], [CUT, 80]]);
  path(m.stocks.TORE, [[OPEN, 100], [CUT, 100]]);
  m.busts = [{ t: 'TORE', name: 'Toreador Ateliers', kind: 'clan', ms: OPEN + 10 * H, price: 39 }];
  m.events = [{ ms: OPEN + 6 * H, t: 'VENT', pct: 0.2 }, { ms: OPEN + 8 * H, t: null, pct: -0.15 }];
  m.news = [{ ms: OPEN + 6 * H, t: 'VENT', up: true, text: 'Ventrue Toys Α.Ε. (VENT) +20%: συμβόλαιο με τον Πρίγκιπα.' }];
  m.aade = 500;
  const pos = (name, h, net = 0) => ({ name, h, basis: {}, owed: 0, net, trades: 1, follow: null, bonds: [], ins: {}, pend: [] });
  m.pos = { 1: pos('Ιόλη', { VENT: 10 }, 200), 2: pos(null, { VENT: 1000 }, 9e9), 3: pos('Κίμων', { GANG: 5 }, -50), '-9': pos('ΕΣΠΑ', { VENT: 1e9 }, 5e9) };
  m.pos[3].follow = { lead: 1, lead_name: 'Ιόλη', h: {}, cash: 0, in: 0, basis: {} };
  return m;
}
const trades = [
  { character_id: 2, kind: 'sell', ticker: 'VENT', net: 1e12 }, // hidden: never printed
  { character_id: 1, kind: 'sell', ticker: 'VENT', net: 300 },
  { character_id: 3, kind: 'sell', ticker: 'GANG', net: -40 },
  { character_id: -9, kind: 'buy', ticker: 'VENT', net: 0 }, // ΕΣΠΑ: its own item, never ranked
  { character_id: -9, kind: 'sell', ticker: 'GANG', net: 9e12 },
];

describe('Σοφοκλέους Street Journal', () => {
  it('cuts the day at Athens midnight', () => {
    expect(P.dayStart(Date.UTC(2026, 11, 22, 5))).toBe(CUT);
    expect(P.dayStart(CUT)).toBe(CUT);
    expect(P.dayStart(CUT - 1)).toBe(OPEN);
    expect(P.dateKey(CUT - 1)).toBe('2026-12-21');
  });

  it('prints the day up to midnight, never a hidden player, never a bust as a gain', () => {
    const pg = P.build(market(), { cut: CUT, trades, prev: { aade: 200 } });
    expect(pg.issue).toBe(1);
    expect(pg.gainers.map((g) => g.t)).toEqual(['VENT']);
    expect(pg.gainers[0].chg).toBeCloseTo(0.5); // 100 -> 150 at midnight, not tomorrow's 999
    expect(pg.losers.map((g) => g.t)).toEqual(['GANG']);
    expect(pg.busts.map((b) => b.t)).toEqual(['TORE']);
    expect(pg.board_event.pct).toBe(-0.15);
    expect(pg.events.find((e) => e.t === 'VENT').why).toBe('συμβόλαιο με τον Πρίγκιπα.');
    expect(pg.aade).toEqual({ day: 300, total: 500 });
    const names = JSON.stringify([pg.rich, pg.best, pg.worst, pg.busy, pg.followed]);
    expect(names).not.toMatch(/null,"value"/);
    expect(pg.rich.map((r) => r.name)).toEqual(['Ιόλη', 'Κίμων']);
    expect(pg.rich[0].value).toBe(1500);
    expect(pg.best).toMatchObject({ name: 'Ιόλη', net: 300 });
    expect(pg.worst).toMatchObject({ name: 'Κίμων', net: -40 });
    expect(pg.followed).toEqual({ name: 'Ιόλη', n: 1 });
    expect(pg.espa).toEqual({ n: 2, buy: [{ t: 'VENT', name: pg.board.find((r) => r.t === 'VENT').name }], sell: [{ t: 'GANG', name: pg.board.find((r) => r.t === 'GANG').name }] });
    expect(P.words(pg).story.some((l) => /^Ventrue.*\(VENT\): .*ΕΣΠΑ/.test(l))).toBe(true); // told as news: the state funded it
    expect(pg.busy?.name).not.toBe('ΕΣΠΑ');
    expect(P.words(pg).pic).toBe('bust');
  });

  it('ranks the final edition by what each player made', () => {
    const m = market();
    m.closed = true;
    m.closed_ms = CUT;
    const pg = P.build(m, { cut: CUT, trades, final: true });
    expect(pg.winners.map((r) => r.name)).toEqual(['Ιόλη']);
    expect(pg.loser).toMatchObject({ name: 'Κίμων', net: -50 });
    expect(P.words(pg).pic).toBe('final');
  });

  it('draws every character of every edition with the bundled fonts', () => {
    const m = market();
    for (const pg of [P.build(m, { cut: CUT, trades }), P.build({ ...m, closed: true, closed_ms: CUT }, { cut: CUT, trades, final: true })]) {
      const wd = P.words(pg);
      for (const pic of require('../services/snowPaperArt').KINDS) expect(P.svgOf(pg, { ...wd, pic }).missing).toEqual([]);
    }
  });

  it('leaves out what the fonts cannot draw instead of printing boxes', () => {
    const m = market();
    m.pos[1].name = 'Ιόλη 🎄 Știrbu';
    const pg = P.build(m, { cut: CUT, trades });
    const { svg, missing } = P.svgOf(pg, P.words(pg));
    expect(missing).toEqual(['🎄']); // Ș is drawn (Latin Extended is in the fonts)
    expect(svg).toContain('<path');
  });

  it('posts the page as one PNG with a line of text to the news channel', async () => {
    const pg = P.build(market(), { cut: CUT, trades });
    const wd = P.words(pg);
    const png = Buffer.from('png');
    const settings = { discord_enabled: 'true', discord_channel_id: '42' };
    let sent = null;
    await P.post({ pg, wd, png }, { getSetting: async (k, d) => settings[k] ?? d, send: async (id, body) => { sent = { id, body }; } });
    expect(sent.id).toBe('42');
    expect(sent.body.content).toBe(`**Σοφοκλέους Street Journal**, φύλλο 1: ${wd.title}`); // no link: the paper lives on Discord only
    expect(sent.body._customFile).toEqual({ name: 'sofokleous-street-journal-2026-12-21.png', type: 'image/png', data: png });
    settings.discord_enabled = 'false';
    await expect(P.post({ pg, wd, png }, { getSetting: async (k, d) => settings[k] ?? d, send: async () => {} })).rejects.toThrow(/turned off/);
  });

  it('lets the AI rewrite the words only, and falls back on anything odd', async () => {
    const pg = P.build(market(), { cut: CUT, trades, prev: { aade: 200 } });
    const wd = P.words(pg);
    const fake = (j) => async () => ({ text: JSON.stringify(j) });
    const ai = await P.aiWords(pg, wd, fake({ title: 'Μαύρη Δευτέρα 🎄', deck: 'x', caption: 'y', story: ['α', 'β'], tips: ['γ'] }));
    expect(ai.title).toBe('Μαύρη Δευτέρα');
    expect(ai.tips.map((t) => t.t)).toEqual(wd.tips.map((t) => t.t)); // the picks stay the code's
    expect(ai.tips[0].why).toBe('γ');
    expect(ai.pic).toBe(wd.pic);
    const named = await P.aiWords(pg, wd, fake({ title: 'Athens by Night crash', story: [] }));
    expect(named.title).toBe(wd.title);
    expect(named.story).toEqual(wd.story);
    expect(await P.aiWords(pg, wd, async () => { throw new Error('down'); })).toBe(wd);
  });
});
