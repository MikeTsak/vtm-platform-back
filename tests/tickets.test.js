// tests/tickets.test.js — online ticket sales: server-side pricing, capacity holds,
// payment confirmed only by asking the provider, one email per payment, door check-in.
const { setupTestDatabase, teardownTestDatabase, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser } = require('./setup/helpers');
const { googleCalendarUrl, createOrder } = require('../services/tickets');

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
  await pool.query('DELETE FROM events WHERE title = ?', ['Test Gathering']); // cascades to the rest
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
});

test('google calendar link uses Athens time', () => {
  const url = googleCalendarUrl({ title: 'X', start: '2026-06-01T16:00:00Z' });
  expect(url).toContain('dates=20260601T190000%2F20260601T230000');
});
