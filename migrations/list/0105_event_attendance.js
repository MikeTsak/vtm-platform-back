// back/migrations/list/0105_event_attendance.js
// Migration 0105: who was present or absent at each chronicle night (events.id).
//   event_attendance   (no FK to characters: it is system-versioned, like users) one row per (night, character). present 1 = was there, 0 = was not.
//                      No row = not marked yet, which is different from absent.
// Written by the admin attendance tool (routes/tickets.js /api/admin/tickets/attendance/*).
module.exports = {
  name: '0105_event_attendance',
  async up(pool) {
    await pool.query(`CREATE TABLE IF NOT EXISTS event_attendance (
      event_id INT NOT NULL,
      character_id INT NOT NULL,
      present TINYINT(1) NOT NULL,
      marked_by INT DEFAULT NULL,
      marked_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
      PRIMARY KEY (event_id, character_id),
      KEY event_attendance_char (character_id),
      CONSTRAINT event_attendance_event_fk FOREIGN KEY (event_id) REFERENCES events (id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
  },
};
