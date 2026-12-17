ALTER TABLE `sites` ADD COLUMN `checkin_config` text;
--> statement-breakpoint
ALTER TABLE `checkin_logs` ADD COLUMN `reward_details` text;
