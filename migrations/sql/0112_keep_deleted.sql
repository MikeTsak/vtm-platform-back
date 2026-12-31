-- 0112: chat, email and log tables keep what is deleted or edited (row history).
-- The next backend deploy applies this by itself; by hand only to have it earlier.
-- Run in one go (phpMyAdmin > SQL). Stop the import at an error: a table that says
-- "already system-versioned" is done.
SET SESSION lock_wait_timeout = 30;
SET SESSION system_versioning_alter_history = KEEP;

ALTER TABLE `vtm`.`chat_messages` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`chat_messages` MODIFY COLUMN `read_at` timestamp NULL DEFAULT NULL WITHOUT SYSTEM VERSIONING, MODIFY COLUMN `delivered_at` timestamp NULL DEFAULT NULL WITHOUT SYSTEM VERSIONING;
ALTER TABLE `vtm`.`chat_groups` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`chat_group_members` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`chat_group_members` MODIFY COLUMN `last_read_at` timestamp NULL DEFAULT current_timestamp() WITHOUT SYSTEM VERSIONING;
ALTER TABLE `vtm`.`chat_group_messages` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`chat_message_reactions` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`npc_messages` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`npc_messages` MODIFY COLUMN `read_at` timestamp NULL DEFAULT NULL WITHOUT SYSTEM VERSIONING, MODIFY COLUMN `delivered_at` timestamp NULL DEFAULT NULL WITHOUT SYSTEM VERSIONING;
ALTER TABLE `vtm`.`email_identities` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`email_threads` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`email_threads` MODIFY COLUMN `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp() WITHOUT SYSTEM VERSIONING;
ALTER TABLE `vtm`.`email_messages` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`email_messages` MODIFY COLUMN `is_read` tinyint(4) DEFAULT 0 WITHOUT SYSTEM VERSIONING;
ALTER TABLE `vtm`.`anonymous_notes` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`anonymous_notes` MODIFY COLUMN `read_at` datetime DEFAULT NULL WITHOUT SYSTEM VERSIONING;
ALTER TABLE `vtm`.`dice_rolls` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`xp_log` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`coterie_xp_log` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`court_ghoul_registry` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`domains` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`domain_members` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`domain_incidents` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`hunt_group_members` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`event_attendance` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`elysium_invitation_versions` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`ghoul_feedings` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`inventory_transfers` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`ticket_events` ADD SYSTEM VERSIONING;
ALTER TABLE `vtm`.`ticket_types` ADD SYSTEM VERSIONING;

-- In the WIKI database (its own schema, select it first; the backend also does this at every start):
-- ALTER TABLE `wiki_journal_entries` ADD SYSTEM VERSIONING;
-- ALTER TABLE `wiki_timeline_events` ADD SYSTEM VERSIONING;
-- ALTER TABLE `wiki_admin_notes` ADD SYSTEM VERSIONING;
-- ALTER TABLE `wiki_elysium_board_members` ADD SYSTEM VERSIONING;
