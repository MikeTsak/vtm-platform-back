// back/migrations/list/0102_tickets.js
// Migration 0102: online ticket sales (tickets.attlarp.gr).
//   ticket_events       turns a calendar event (events.id, the admin Calendar's own row) into a
//                       sellable one: venue, sales window, per-order cap, published switch. The
//                       date/title stay on `events` so the Calendar remains the source of truth.
//   ticket_types        what is sold for it: price in cents, capacity (NULL = unlimited).
//   ticket_orders       one purchase, by a portal user (user_id, no FK: users is system-versioned) or a guest (email only). The
//                       public_token is the unguessable key of the customer's order page. Capacity
//                       counts paid orders plus pending ones whose expires_at is still in the future.
//   ticket_order_items  lines of an order, price frozen at purchase time.
//   tickets             one row per seat, created when the order is paid; `code` is what the QR holds.
// Written by routes/tickets.js; payment confirmed by services/viva.js + services/tickets.js.
module.exports = {
  name: '0102_tickets',
  async up(pool) {
    await pool.query(`CREATE TABLE IF NOT EXISTS ticket_events (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      event_id INT NOT NULL,
      location VARCHAR(255) DEFAULT NULL,
      location_url VARCHAR(500) DEFAULT NULL,
      ends_at DATETIME DEFAULT NULL,
      sales_open_at DATETIME DEFAULT NULL,
      sales_close_at DATETIME DEFAULT NULL,
      max_per_order TINYINT UNSIGNED NOT NULL DEFAULT 6,
      published TINYINT(1) NOT NULL DEFAULT 0,
      created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY ticket_events_event (event_id),
      CONSTRAINT ticket_events_event_fk FOREIGN KEY (event_id) REFERENCES events (id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

    await pool.query(`CREATE TABLE IF NOT EXISTS ticket_types (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      ticket_event_id BIGINT UNSIGNED NOT NULL,
      name VARCHAR(120) NOT NULL,
      description VARCHAR(500) DEFAULT NULL,
      price_cents INT UNSIGNED NOT NULL,
      capacity INT UNSIGNED DEFAULT NULL,
      sort_order INT NOT NULL DEFAULT 0,
      active TINYINT(1) NOT NULL DEFAULT 1,
      KEY ticket_types_event (ticket_event_id, sort_order),
      CONSTRAINT ticket_types_event_fk FOREIGN KEY (ticket_event_id) REFERENCES ticket_events (id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

    await pool.query(`CREATE TABLE IF NOT EXISTS ticket_orders (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      public_token CHAR(32) NOT NULL,
      ticket_event_id BIGINT UNSIGNED NOT NULL,
      user_id INT DEFAULT NULL,
      email VARCHAR(255) NOT NULL,
      name VARCHAR(191) NOT NULL,
      phone VARCHAR(40) DEFAULT NULL,
      locale CHAR(2) NOT NULL DEFAULT 'el',
      status ENUM('pending','paid','expired','refunded') NOT NULL DEFAULT 'pending',
      total_cents INT UNSIGNED NOT NULL,
      currency CHAR(3) NOT NULL DEFAULT 'EUR',
      provider_order_code VARCHAR(32) DEFAULT NULL,
      provider_txn_id VARCHAR(64) DEFAULT NULL,
      receipt_ref VARCHAR(191) DEFAULT NULL,
      client_key VARCHAR(64) DEFAULT NULL,
      expires_at DATETIME NOT NULL,
      paid_at DATETIME DEFAULT NULL,
      emailed_at DATETIME DEFAULT NULL,
      created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY ticket_orders_token (public_token),
      UNIQUE KEY ticket_orders_provider (provider_order_code),
      UNIQUE KEY ticket_orders_client_key (client_key),
      KEY ticket_orders_event (ticket_event_id, status),
      KEY ticket_orders_user (user_id),
      CONSTRAINT ticket_orders_event_fk FOREIGN KEY (ticket_event_id) REFERENCES ticket_events (id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

    await pool.query(`CREATE TABLE IF NOT EXISTS ticket_order_items (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      order_id BIGINT UNSIGNED NOT NULL,
      ticket_type_id BIGINT UNSIGNED NOT NULL,
      qty SMALLINT UNSIGNED NOT NULL,
      unit_price_cents INT UNSIGNED NOT NULL,
      KEY ticket_order_items_order (order_id),
      KEY ticket_order_items_type (ticket_type_id),
      CONSTRAINT ticket_order_items_order_fk FOREIGN KEY (order_id) REFERENCES ticket_orders (id) ON DELETE CASCADE,
      CONSTRAINT ticket_order_items_type_fk FOREIGN KEY (ticket_type_id) REFERENCES ticket_types (id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

    await pool.query(`CREATE TABLE IF NOT EXISTS tickets (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      order_id BIGINT UNSIGNED NOT NULL,
      ticket_type_id BIGINT UNSIGNED NOT NULL,
      code CHAR(12) NOT NULL,
      checked_in_at DATETIME DEFAULT NULL,
      checked_in_by INT DEFAULT NULL,
      UNIQUE KEY tickets_code (code),
      KEY tickets_order (order_id),
      CONSTRAINT tickets_order_fk FOREIGN KEY (order_id) REFERENCES ticket_orders (id) ON DELETE CASCADE,
      CONSTRAINT tickets_type_fk FOREIGN KEY (ticket_type_id) REFERENCES ticket_types (id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
  },
};
