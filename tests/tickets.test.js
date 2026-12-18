// tests/tickets.test.js — online ticket sales: server-side pricing, capacity holds,
// payment confirmed only by asking the provider, one email per payment, door check-in.
const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser } = require('./setup/helpers');
const { googleCalendarUrl, createOrder, ensureDraft, plainTitle, icsEvent } = require('../services/tickets');

let pool, app, admin, teId, typeId;
const json = (res) => JSON.parse(res.body);
const buy = (payload) => app.inject({ method: 'POST', url: '/api/tickets/orders', payload: { name: 'Guest One', email: 'guest@example.test', ticket_event_id: teId, ...payload } });
const confirm = (token, t) => app.inject({ method: 'POST', url: `/api/tickets/orders/${token}/confirm`, payload: { t } });

beforeAll(async () => {
  pool = await setupTestDatabase();
  await truncateAll();
  app = buildTestApp(pool);
  await app.ready();
  admin = await registerUser(app, { displayName: 'Boss' });
  await pool.query("UPDATE users SET role='admin' WHERE id=?", [admin.user.id]);
  const login = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: admin.email, password: admin.password } });
  admin.cookie = login.cookies.map((c) => `${c.name}=${c.value}`).join('; ');

  const [ev] = await pool.query("INSERT INTO events (title, date) VALUES ('Test Gathering', NOW() + INTERVAL 10 DAY)");
  const mk = await app.inject({ method: 'POST', url: '/api/admin/tickets/events', headers: { cookie: admin.cookie }, payload: { event_id: ev.insertId, location: 'Athens', published: true } });
  teId = json(mk).id;
  const ty = await app.inject({ method: 'POST', url: `/api/admin/tickets/events/${teId}/types`, headers: { cookie: admin.cookie }, payload: { name: 'Player', price_cents: 1000, capacity: 2 } });
  typeId = json(ty).id;
});

afterAll(async () => {
  await pool.query('DELETE FROM ticket_orders'); // orders keep an event from being deleted
  await pool.query("DELETE FROM events WHERE title IN ('Test Gathering', 'Old Night', 'Next Night')"); // cascades to the rest
  await app.close();
  await teardownTestDatabase();
});

test('only admins manage ticket sales', async () => {
  const res = await app.inject({ method: 'POST', url: '/api/admin/tickets/events', payload: { event_id: 1 } });
  expect(res.statusCode).toBe(401);
});

test('price comes from the server and seats are held while a payment is pending', async () => {
  const a = await buy({ items: [{ ticket_type_id: typeId, qty: 2, price_cents: 1 }], client_key: 'k1' });
  expect(a.statusCode).toBe(200);
  expect(json(a).checkout_url).toMatch(/^https:\/\/pay\.test\//);
  const [[o]] = await pool.query('SELECT * FROM ticket_orders WHERE public_token = ?', [json(a).token]);
  expect(o.total_cents).toBe(2000); // the client's price_cents is ignored

  expect(json(await buy({ items: [{ ticket_type_id: typeId, qty: 2 }], client_key: 'k1' })).token).toBe(json(a).token); // double submit
  expect((await buy({ items: [{ ticket_type_id: typeId, qty: 1 }] })).statusCode).toBe(409); // both seats are held

  await pool.query('UPDATE ticket_orders SET expires_at = NOW() - INTERVAL 1 MINUTE WHERE id = ?', [o.id]);
  expect((await buy({ items: [{ ticket_type_id: typeId, qty: 1 }] })).statusCode).toBe(200); // hold ran out, seat is free again
  await pool.query("UPDATE ticket_orders SET status = 'expired' WHERE status = 'pending' AND id <> ?", [o.id]);
});

test('payment is confirmed only when the provider agrees, and the email goes out once', async () => {
  const [[o]] = await pool.query("SELECT * FROM ticket_orders WHERE client_key = 'k1'");
  await pool.query("UPDATE ticket_orders SET expires_at = NOW() + INTERVAL 10 MINUTE WHERE id = ?", [o.id]);

  app.testProvider.getTransaction = async () => ({ statusId: 'F', orderCode: o.provider_order_code, amount: 1 }); // wrong amount
  expect(json(await confirm(o.public_token, 'tx1')).status).toBe('pending');
  app.testProvider.getTransaction = async () => ({ statusId: 'F', orderCode: '999', amount: 20 }); // someone else's payment
  expect(json(await confirm(o.public_token, 'tx1')).status).toBe('pending');

  app.testProvider.getTransaction = async () => ({ statusId: 'F', orderCode: o.provider_order_code, amount: 20 });
  const paid = json(await confirm(o.public_token, 'tx1'));
  expect(paid.status).toBe('paid');
  expect(paid.tickets).toHaveLength(2);
  expect(paid.calendar_url).toContain('calendar.google.com');

  await confirm(o.public_token, 'tx1');
  await app.inject({ method: 'POST', url: '/api/tickets/viva/webhook', payload: { EventTypeId: 1796, EventData: { OrderCode: o.provider_order_code, TransactionId: 'tx1' } } });
  expect(app.testTicketEmails).toEqual([o.id]); // retries do not send a second email
  const [[n]] = await pool.query('SELECT COUNT(*) AS n FROM tickets WHERE order_id = ?', [o.id]);
  expect(n.n).toBe(2);
});

test('the last seat goes to exactly one of five simultaneous buyers', async () => {
  const ty = await app.inject({ method: 'POST', url: `/api/admin/tickets/events/${teId}/types`, headers: { cookie: admin.cookie }, payload: { name: 'Last seat', price_cents: 500, capacity: 1 } });
  const lastId = json(ty).id;
  const tries = await Promise.allSettled(Array.from({ length: 5 }, (_, i) => createOrder(pool, {
    ticketEventId: teId, items: [{ ticket_type_id: lastId, qty: 1 }], name: `Buyer ${i}`, email: `b${i}@example.test`,
  })));
  expect(tries.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
  expect(tries.filter((r) => r.status === 'rejected').every((r) => r.reason.status === 409)).toBe(true);
});

test('the return page and the webhook arriving together send one email', async () => {
  const open = await app.inject({ method: 'POST', url: `/api/admin/tickets/events/${teId}/types`, headers: { cookie: admin.cookie }, payload: { name: 'Open', price_cents: 1000 } });
  const a = json(await buy({ items: [{ ticket_type_id: json(open).id, qty: 1 }], email: 'race@example.test' }));
  const [[o]] = await pool.query('SELECT * FROM ticket_orders WHERE public_token = ?', [a.token]);
  app.testProvider.getTransaction = async () => ({ statusId: 'F', orderCode: o.provider_order_code, amount: 10 });
  app.testTicketEmails.length = 0;
  await Promise.all([
    confirm(a.token, 'tx2'),
    app.inject({ method: 'POST', url: '/api/tickets/viva/webhook', payload: { EventTypeId: 1796, EventData: { OrderCode: o.provider_order_code, TransactionId: 'tx2' } } }),
  ]);
  expect(app.testTicketEmails).toEqual([o.id]);
});

test('door check-in accepts a ticket once', async () => {
  const [[t]] = await pool.query('SELECT code FROM tickets LIMIT 1');
  const scan = (code) => app.inject({ method: 'POST', url: '/api/admin/tickets/checkin', headers: { cookie: admin.cookie }, payload: { code } });
  expect(json(await scan(t.code.toLowerCase())).result).toBe('ok');
  expect(json(await scan(t.code)).result).toBe('already');
  expect(json(await scan('NOPE')).result).toBe('unknown');
  // the scanner passes the night it is checking: a ticket for another night is refused and NOT marked
  const [[other]] = await pool.query('SELECT code FROM tickets WHERE checked_in_at IS NULL LIMIT 1');
  if (other) {
    const wrong = json(await app.inject({ method: 'POST', url: '/api/admin/tickets/checkin', headers: { cookie: admin.cookie }, payload: { code: other.code, ticket_event_id: 999999 } }));
    expect(wrong.result).toBe('wrong_night');
    const [[still]] = await pool.query('SELECT checked_in_at FROM tickets WHERE code = ?', [other.code]);
    expect(still.checked_in_at).toBeNull();
  }
  const first = json(await scan(t.code));
  expect(first).toMatchObject({ result: 'already', party: expect.any(Number), party_in: expect.any(Number) });
});

test('google calendar link uses Athens time', () => {
  const url = googleCalendarUrl({ title: 'X', start: '2026-06-01T16:00:00Z' });
  expect(url).toContain('dates=20260601T190000%2F20260601T230000');
});

test('titles lose their calendar emoji', () => {
  expect(plainTitle('🏙️ Modern Day Event IV')).toBe('Modern Day Event IV');
  expect(plainTitle('⚜️ Grand Event (Day 1)')).toBe('Grand Event (Day 1)');
});

test('the invitation is read only by an invited player; the barred never learn where', async () => {
  const [[te]] = await pool.query('SELECT event_id FROM ticket_events WHERE id = ?', [teId]);
  const inv = (cookie) => app.inject({ method: 'GET', url: `/api/tickets/events/${teId}/invitation`, headers: cookie ? { cookie } : {} });
  expect((await inv()).statusCode).toBe(401);
  await pool.query(`INSERT INTO elysium_invitations (event_id, name, location, body, design, barred, published_at)
    VALUES (?, 'A Night', 'Secret Hall', 'Come.', '{}', '[]', NOW())`, [te.event_id]);
  const [c] = await pool.query("INSERT INTO characters (user_id, name, clan, sheet) VALUES (?, 'Lady Test', 'Toreador', '{}')", [admin.user.id]);
  const ok = json(await inv(admin.cookie));
  expect(ok).toMatchObject({ status: 'invited', character: { name: 'Lady Test', clan: 'Toreador' } });
  expect(ok.invitation.location).toBe('Secret Hall');
  await pool.query('UPDATE elysium_invitations SET barred = ? WHERE event_id = ?', [JSON.stringify([c.insertId]), te.event_id]);
  const barred = json(await inv(admin.cookie));
  expect(barred.status).toBe('barred');
  expect(barred.invitation).toBeNull();
  await pool.query('DELETE FROM elysium_invitations WHERE event_id = ?', [te.event_id]);
  await pool.query('DELETE FROM characters WHERE id = ?', [c.insertId]);
});

test('played nights show in the archive with their partner', async () => {
  const [ev] = await pool.query("INSERT INTO events (title, date) VALUES ('Old Night', NOW() - INTERVAL 30 DAY)");
  const mk = await app.inject({ method: 'POST', url: '/api/admin/tickets/events', headers: { cookie: admin.cookie },
    payload: { event_id: ev.insertId, published: true, partner: 'Cerebral Productions', attendance: 42 } });
  expect(mk.statusCode).toBe(200);
  const arch = json(await app.inject({ method: 'GET', url: '/api/tickets/archive' })).events;
  expect(arch.find((x) => x.title === 'Old Night')).toMatchObject({ partner: 'Cerebral Productions' });
  expect(arch[0].attendance).toBeUndefined(); // head counts stay in the admin view
});

test('a new Calendar night gets an unpublished draft copied from the last ticketed one', async () => {
  const [ev] = await pool.query("INSERT INTO events (title, date) VALUES ('Next Night', NOW() + INTERVAL 40 DAY)");
  const id = await ensureDraft(pool, ev.insertId);
  const [[d]] = await pool.query('SELECT * FROM ticket_events WHERE id = ?', [id]);
  expect(d).toMatchObject({ published: 0, location: 'Athens' });
  const [types] = await pool.query('SELECT name, price_cents FROM ticket_types WHERE ticket_event_id = ?', [id]);
  expect(types.length).toBeGreaterThan(0);
  expect(await ensureDraft(pool, ev.insertId)).toBeFalsy(); // only once
});

test('admin: map link must be https, test email goes out, ledger lists orders', async () => {
  const bad = await app.inject({ method: 'PATCH', url: `/api/admin/tickets/events/${teId}`, headers: { cookie: admin.cookie }, payload: { location_url: 'javascript:alert(1)' } });
  expect(bad.statusCode).toBe(400);
  const t = await app.inject({ method: 'POST', url: '/api/admin/tickets/test-email', headers: { cookie: admin.cookie }, payload: { to: 'someone@example.test' } });
  expect(t.statusCode).toBe(200);
  expect(app.testTicketTestEmails).toContain('someone@example.test');
  const led = json(await app.inject({ method: 'GET', url: '/api/admin/tickets/orders?status=paid', headers: { cookie: admin.cookie } })).orders;
  expect(led.length).toBeGreaterThan(0);
  expect(led.every((o) => o.status === 'paid')).toBe(true);
});

test('attendance: old characters are listed too, after the active ones; present / absent / cleared', async () => {
  const [ev] = await pool.query("INSERT INTO events (title, date) VALUES ('Old Night', NOW() - INTERVAL 60 DAY)");
  const other = await registerUser(app, { displayName: 'Second' }); // one character per user
  const mk = async (uid, name, dead = 0) => (await pool.query("INSERT INTO characters (user_id, name, clan, sheet, is_deceased) VALUES (?, ?, 'Ventrue', '{}', ?)", [uid, name, dead]))[0].insertId;
  const live = await mk(admin.user.id, 'Alive One'); const dead = await mk(other.user.id, 'Dead One', 1);
  const url = `/api/admin/tickets/attendance/${ev.insertId}`;
  const get = async () => json(await app.inject({ method: 'GET', url, headers: { cookie: admin.cookie } })).characters;
  const put = (payload) => app.inject({ method: 'PUT', url, headers: { cookie: admin.cookie }, payload });

  let list = await get();
  expect(list.map((c) => c.name)).toContain('Alive One');
  expect(list.find((c) => c.name === 'Dead One').status).toBe('deceased'); // was there earlier in the season
  expect(list.find((c) => c.name === 'Alive One').status).toBe('active');
  expect(list.findIndex((c) => c.name === 'Alive One')).toBeLessThan(list.findIndex((c) => c.name === 'Dead One'));
  expect(list.find((c) => c.id === live).present).toBeNull();
  expect((await put({ character_id: live, present: true })).statusCode).toBe(200);
  expect((await get()).find((c) => c.id === live).present).toBe(true);
  await put({ ids: [live], present: false });
  expect((await get()).find((c) => c.id === live).present).toBe(false);
  await put({ ids: [live], present: null });
  expect((await get()).find((c) => c.id === live).present).toBeNull();
  expect((await put({ character_id: live, present: 'yes' })).statusCode).toBe(400);
  expect((await app.inject({ method: 'PUT', url, payload: { character_id: live, present: true } })).statusCode).toBe(401);
  await pool.query('DELETE FROM characters WHERE id IN (?)', [[live, dead]]);
});

test('calendar file: valid iCalendar, escaped text, folded lines, public download', async () => {
  const ics = icsEvent({ uid: 'x', title: 'Night, with; commas', start: '2026-12-19T16:00:00Z', location: 'MICRAASIA', description: 'a'.repeat(200) });
  expect(ics).toContain('BEGIN:VCALENDAR');
  expect(ics).toContain('DTSTART:20261219T160000Z');
  expect(ics).toContain('DTEND:20261219T200000Z'); // 4 h default
  expect(ics).toContain('SUMMARY:Night\\, with\\; commas');
  expect(ics.split('\r\n').every((l) => Buffer.byteLength(l) <= 75)).toBe(true);
  const res = await app.inject({ method: 'GET', url: `/api/tickets/events/${teId}/calendar.ics` });
  expect(res.statusCode).toBe(200);
  expect(res.headers['content-type']).toContain('text/calendar');
  expect(res.body).toContain('SUMMARY:Test Gathering');
  expect((await app.inject({ method: 'GET', url: '/api/tickets/events/999999/calendar.ics' })).statusCode).toBe(404);
});

test('the mock payment provider works only outside production', async () => {
  const viva = require('../services/viva');
  const keep = { m: process.env.VIVA_MOCK, e: process.env.NODE_ENV };
  try {
    process.env.VIVA_MOCK = '1'; process.env.NODE_ENV = 'test';
    expect(viva.configured()).toBe(true);
    const code = await viva.createPaymentOrder({ amountCents: 2000 });
    expect(viva.checkoutUrl(code)).toContain(`MOCK-${code}`);
    expect(await viva.getTransaction(`MOCK-${code}`)).toMatchObject({ statusId: 'F', orderCode: code, amount: 20 });
    expect((await viva.getTransaction('MOCK-nope')).statusId).toBe('E');
    process.env.NODE_ENV = 'production'; // the flag alone must never fake a payment on the real server
    expect(viva.mock()).toBe(false);
  } finally { process.env.VIVA_MOCK = keep.m; process.env.NODE_ENV = keep.e; if (keep.m === undefined) delete process.env.VIVA_MOCK; }
});
