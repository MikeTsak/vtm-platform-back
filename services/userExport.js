// services/userExport.js
//
// A person's data as one JSON document (GDPR access / portability): the
// player's own "Download My Data" (GET /api/users/me/export) and the admin's
// export button (GET /api/admin/users/:id/export) build the same thing.
//
// It covers the login and every character it played, current and retired,
// including the comms that moved to a retired character's archive account
// (services/characterRetirement.js). Left out, as the player can't see them
// either: Storyteller notes (downtime gm_notes, item mechanics/ST notes),
// NPC and email replies still queued, who sent premonitions and anonymous
// notes. For admins only: what an erasure blanked (services/userErasure.js).

const { ERASED_ITEMS_SQL } = require('./userErasure');

// DM partner / group sender name, as chat shows it (an erased account shows
// its placeholder: see routes/chat.js).
const NAME = (u, c) => `COALESCE(${c}.name, ${u}.display_name)`;
const WEARS = (c, u) => `LEFT JOIN characters ${c} ON ${c}.user_id = ${u}.id OR (${c}.id = ${u}.archived_character_id AND ${u}.erased_at IS NULL)`;

// [section, SQL, which ids it takes: 'user' | 'accounts' | 'chars' | 'charNames']
const SECTIONS = [
  ['downtimes', `SELECT id, character_id, title, feeding_type, body, status, gm_resolution, resolved_at, created_at
                   FROM downtimes WHERE character_id IN (?) ORDER BY created_at`, 'chars'],
  ['xp_log', `SELECT character_id, action, target, from_level, to_level, cost, created_at
                FROM xp_log WHERE character_id IN (?) ORDER BY created_at`, 'chars'],
  ['feedings', `SELECT id, character_id, division, predator_type, pool_label, dice_pool, difficulty, outcome,
                       failure_reason, hunger_delta, status, created_at, resolved_at
                  FROM feedings WHERE character_id IN (?) ORDER BY created_at`, 'chars'],
  ['inventory', `SELECT id, character_id, name, item_type, description, quantity, is_equipped, player_notes, created_at
                   FROM inventory_items WHERE character_id IN (?) ORDER BY created_at`, 'chars'],
  ['coteries', `SELECT co.id, co.name, m.character_id FROM coterie_members m JOIN coteries co ON co.id = m.coterie_id
                 WHERE m.user_id IN (?)`, 'accounts'],
  ['boons', `SELECT id, from_name, to_name, boon_level, status, date_incurred, description, details, resolved_at
               FROM boons WHERE from_name IN (?) OR to_name IN (?) ORDER BY date_incurred`, 'charNames'],
  ['dice_rolls', `SELECT id, character_name, roll_type, pool, hunger, results_json, successes, messy_crit, bestial_failure, note, created_at
                    FROM dice_rolls WHERE user_id IN (?) ORDER BY created_at`, 'accounts'],
  ['direct_messages', `SELECT m.id, IF(m.sender_id IN (?), 'sent', 'received') AS direction,
                              IF(m.sender_id IN (?), ${NAME('r', 'cr')}, ${NAME('s', 'cs')}) AS with_name,
                              m.body, m.attachment_id, m.created_at
                         FROM chat_messages m
                         JOIN users s ON s.id = m.sender_id ${WEARS('cs', 's')}
                         JOIN users r ON r.id = m.recipient_id ${WEARS('cr', 'r')}
                        WHERE m.sender_id IN (?) OR m.recipient_id IN (?) ORDER BY m.created_at`, 'accounts4'],
  ['group_messages_sent', `SELECT m.id, g.name AS group_name, m.body, m.attachment_id, m.created_at
                             FROM chat_group_messages m JOIN chat_groups g ON g.id = m.group_id
                            WHERE m.sender_id IN (?) ORDER BY m.created_at`, 'accounts'],
  ['npc_messages', `SELECT m.id, n.name AS npc, m.from_side, m.body, m.attachment_id, m.created_at
                      FROM npc_messages m JOIN npcs n ON n.id = m.npc_id
                     WHERE m.user_id IN (?) AND m.status <> 'queued' ORDER BY m.created_at`, 'accounts'],
  ['emails', `SELECT t.id AS thread_id, t.subject, e.sender_type, e.body, e.attachment_id, e.created_at
                FROM email_threads t JOIN email_messages e ON e.thread_id = t.id
               WHERE t.user_id IN (?) AND e.status <> 'queued' ORDER BY e.created_at`, 'accounts'],
  ['anonymous_notes_received', `SELECT id, body, images, read_at, created_at FROM anonymous_notes
                                 WHERE user_id IN (?) ORDER BY created_at`, 'accounts'],
  ['premonitions_received', `SELECT p.id, p.content_type, p.content_text, p.created_at, pr.viewed_at
                               FROM premonitions p JOIN premonition_recipients pr ON pr.premonition_id = p.id
                              WHERE pr.user_id IN (?) ORDER BY p.created_at`, 'accounts'],
  ['drafts', `SELECT conv_key, subject, to_address, body, created_at, updated_at FROM comms_drafts WHERE user_id IN (?)`, 'accounts'],
  ['rumors_written', `SELECT id, title, body, media_url, created_at FROM rumors WHERE author_id IN (?) ORDER BY created_at`, 'accounts'],
  ['news_written', `SELECT id, type, title, subtitle, body, journalist_name, media_url, created_at
                      FROM news_entries WHERE author_id IN (?) ORDER BY created_at`, 'accounts'],
  ['domain_codex_written', `SELECT id, division, character_id, text, created_at FROM domain_codex_entries
                             WHERE user_id IN (?) ORDER BY created_at`, 'accounts'],
  ['ticket_orders', `SELECT id, name, email, phone, status, total_cents, currency, receipt_ref, paid_at, created_at
                       FROM ticket_orders WHERE user_id = ? ORDER BY created_at`, 'user'],
  ['sessions', `SELECT session_start, last_active, duration_seconds FROM user_sessions WHERE user_id = ? ORDER BY session_start`, 'user'],
];

// The export, or null if there is no such (real) account.
async function buildUserExport(pool, userId, { admin = false } = {}) {
  const [[user]] = await pool.query(
    `SELECT id, email, display_name, role, discord_id, theme, ui_sounds_enabled, created_at, erased_at
       FROM users WHERE id = ? AND archived_character_id IS NULL`, [userId]
  );
  if (!user) return null;

  const [characters] = await pool.query(
    `SELECT id, name, clan, xp, sheet, created_at, retired_at, is_deceased, is_left, is_missing, is_exiled
       FROM characters WHERE user_id = ? OR retired_user_id = ? ORDER BY created_at`, [userId, userId]
  );
  const charIds = characters.map((c) => c.id);
  const [archives] = charIds.length
    ? await pool.query('SELECT id FROM users WHERE archived_character_id IN (?)', [charIds])
    : [[]];
  const accounts = [userId, ...archives.map((a) => a.id)];
  const names = characters.map((c) => c.name);

  const out = { exported_at: new Date().toISOString(), user, characters };
  for (const [section, sql, by] of SECTIONS) {
    const params = {
      user: [userId],
      accounts: [accounts],
      accounts4: [accounts, accounts, accounts, accounts],
      chars: charIds.length ? [charIds] : null,
      charNames: names.length ? [names, names] : null,
    }[by];
    out[section] = params ? (await pool.query(sql, params))[0] : [];
  }
  if (admin) {
    // Image files by size: GET /api/admin/erased-content/:id/file fetches one.
    [out.erased_content] = await pool.query(ERASED_ITEMS_SQL, [userId]);
  }
  return out;
}

module.exports = { buildUserExport };
