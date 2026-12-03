ALTER TABLE `checkin_logs` ADD COLUMN `preset_id` TEXT;
ALTER TABLE `checkin_logs` ADD COLUMN `reward_kind` TEXT;
ALTER TABLE `checkin_logs` ADD COLUMN `verification_state` TEXT;
ALTER TABLE `sites` ADD COLUMN `checkin_preset` VARCHAR(191) NOT NULL DEFAULT 'auto';
ALTER TABLE `sites` ADD COLUMN `checkin_detection` TEXT;
