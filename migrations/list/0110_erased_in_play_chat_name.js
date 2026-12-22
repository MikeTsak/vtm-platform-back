// back/migrations/list/0110_erased_in_play_chat_name.js
// Migration 0110, data only: the character a GDPR-erased player had in play
// keeps its name in chat and stays a contact in play (user 12-22). Erasures
// run before this stamped that character's archive account too (erased_at and
// the placeholder name); this gives it back its name. Older characters'
// archive accounts stay erased. services/userErasure.js no longer stamps it.
module.exports = {
  name: '0110_erased_in_play_chat_name',
  async up(pool) {
    await pool.query(
      `UPDATE users a
         JOIN characters c ON c.id = a.archived_character_id
         JOIN users eu ON eu.id = c.retired_user_id AND eu.erased_at = c.retired_at
          SET a.display_name = c.name, a.erased_at = NULL
        WHERE a.erased_at IS NOT NULL`
    );
  },
};
