// services/elysiumGuest.js
//
// Who may read an Elysium invitation. One definition for the portal (routes/elysium.js)
// and the ticket shop (routes/tickets.js): the barred and the blood-hunted learn only
// that they are not welcome, never where the court meets, and the two must not drift.

const parseJson = (raw, fallback) => {
  if (raw == null) return fallback;
  if (typeof raw === 'object') return raw;
  try { return JSON.parse(raw); } catch { return fallback; }
};

async function loadInvitation(pool, eventId) {
  const [[row]] = await pool.query('SELECT * FROM elysium_invitations WHERE event_id = ?', [eventId]);
  if (!row) return null;
  return { ...row, design: parseJson(row.design, {}), barred: parseJson(row.barred, []) };
}

// -> { inv, character, status: 'pending' | 'barred' | 'invited' }
async function guestView(pool, eventId, userId) {
  const inv = await loadInvitation(pool, eventId);
  const [[character]] = await pool.query(
    'SELECT id, name, clan, is_bloodhunted FROM characters WHERE user_id = ? ORDER BY (COALESCE(is_ex, 0) + COALESCE(is_deceased, 0)) ASC, id ASC LIMIT 1',
    [userId]
  );
  const published = !!inv?.published_at;
  const barred = !!character && (!!character.is_bloodhunted || (inv?.barred || []).includes(character.id));
  return { inv, character, status: !published ? 'pending' : barred ? 'barred' : 'invited' };
}

module.exports = { parseJson, loadInvitation, guestView };
