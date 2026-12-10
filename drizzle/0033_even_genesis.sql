CREATE TABLE `insight_day_usage` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`local_day` text NOT NULL,
	`site_id_snapshot` integer DEFAULT 0 NOT NULL,
	`platform_snapshot` text DEFAULT 'unknown' NOT NULL,
	`access_type` text DEFAULT 'unknown' NOT NULL,
	`model` text NOT NULL,
	`success_count` integer DEFAULT 0 NOT NULL,
	`failed_count` integer DEFAULT 0 NOT NULL,
	`retried_count` integer DEFAULT 0 NOT NULL,
	`client_abort_count` integer DEFAULT 0 NOT NULL,
	`prompt_tokens` integer DEFAULT 0 NOT NULL,
	`prompt_token_samples` integer DEFAULT 0 NOT NULL,
	`completion_tokens` integer DEFAULT 0 NOT NULL,
	`completion_token_samples` integer DEFAULT 0 NOT NULL,
	`total_tokens` integer DEFAULT 0 NOT NULL,
	`total_token_samples` integer DEFAULT 0 NOT NULL,
	`estimated_cost` real DEFAULT 0 NOT NULL,
	`cost_samples` integer DEFAULT 0 NOT NULL,
	`latency_sum` integer DEFAULT 0 NOT NULL,
	`latency_samples` integer DEFAULT 0 NOT NULL,
	`updated_at` text DEFAULT (datetime('now')) NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `insight_day_usage_dimensions_unique` ON `insight_day_usage` (`local_day`,`site_id_snapshot`,`platform_snapshot`,`access_type`,`model`);--> statement-breakpoint
CREATE INDEX `insight_day_usage_day_access_idx` ON `insight_day_usage` (`local_day`,`access_type`);--> statement-breakpoint
ALTER TABLE `proxy_logs` ADD `access_type_snapshot` text;--> statement-breakpoint
ALTER TABLE `proxy_logs` ADD `termination_reason` text;--> statement-breakpoint
ALTER TABLE `proxy_logs` ADD `source_snapshot` text;--> statement-breakpoint
CREATE INDEX `proxy_logs_access_created_at_idx` ON `proxy_logs` (`access_type_snapshot`,`created_at`);--> statement-breakpoint
ALTER TABLE `route_channels` ADD `sort_order` integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE `token_routes` ADD `routing_config` text;