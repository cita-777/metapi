CREATE TABLE IF NOT EXISTS `redaction_records` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`created_at` text DEFAULT (datetime('now')),
	`downstream_path` text,
	`model_requested` text,
	`model_actual` text,
	`site_id` integer,
	`site_name` text,
	`agent` text,
	`client_kind` text,
	`masked` integer DEFAULT 0 NOT NULL,
	`blocked` integer DEFAULT false,
	`values_json` text
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `redaction_records_created_at_idx` ON `redaction_records` (`created_at`);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `redaction_records_site_created_at_idx` ON `redaction_records` (`site_id`,`created_at`);
