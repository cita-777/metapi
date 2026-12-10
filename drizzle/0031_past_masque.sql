ALTER TABLE `account_tokens` ADD `model_allowlist` text;--> statement-breakpoint
ALTER TABLE `account_tokens` ADD `revision` integer DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE `account_tokens` ADD `account_identity_revision` integer DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE `account_tokens` ADD `identity_status` text DEFAULT 'active' NOT NULL;--> statement-breakpoint
ALTER TABLE `accounts` ADD `identity_revision` integer DEFAULT 1 NOT NULL;