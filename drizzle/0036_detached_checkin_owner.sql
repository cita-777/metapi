PRAGMA foreign_keys=OFF;--> statement-breakpoint
CREATE TABLE `__new_checkin_logs` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`account_id` integer,
	`status` text NOT NULL,
	`identity_snapshot` text,
	`message` text,
	`reward` text,
	`preset_id` text,
	`reward_kind` text,
	`verification_state` text,
	`created_at` text DEFAULT (datetime('now')),
	FOREIGN KEY (`account_id`) REFERENCES `accounts`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
INSERT INTO `__new_checkin_logs`("id", "account_id", "status", "identity_snapshot", "message", "reward", "preset_id", "reward_kind", "verification_state", "created_at") SELECT "id", "account_id", "status", "identity_snapshot", "message", "reward", "preset_id", "reward_kind", "verification_state", "created_at" FROM `checkin_logs`;--> statement-breakpoint
DROP TABLE `checkin_logs`;--> statement-breakpoint
ALTER TABLE `__new_checkin_logs` RENAME TO `checkin_logs`;--> statement-breakpoint
PRAGMA foreign_keys=ON;--> statement-breakpoint
CREATE INDEX `checkin_logs_account_created_at_idx` ON `checkin_logs` (`account_id`,`created_at`);--> statement-breakpoint
CREATE INDEX `checkin_logs_created_at_idx` ON `checkin_logs` (`created_at`);--> statement-breakpoint
CREATE INDEX `checkin_logs_status_idx` ON `checkin_logs` (`status`);