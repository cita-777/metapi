CREATE TABLE IF NOT EXISTS `redaction_records` (`id` INT AUTO_INCREMENT NOT NULL PRIMARY KEY, `created_at` VARCHAR(191) DEFAULT (DATE_FORMAT(NOW(), '%Y-%m-%d %H:%i:%s')), `downstream_path` TEXT, `model_requested` TEXT, `model_actual` TEXT, `site_id` INT, `site_name` TEXT, `agent` TEXT, `client_kind` TEXT, `masked` INT NOT NULL DEFAULT 0, `blocked` BOOLEAN DEFAULT false, `values_json` JSON);
ALTER TABLE `sites` ADD COLUMN `unredacted` INT DEFAULT 0;
CREATE INDEX `redaction_records_created_at_idx` ON `redaction_records` (`created_at`);
CREATE INDEX `redaction_records_site_created_at_idx` ON `redaction_records` (`site_id`, `created_at`);
