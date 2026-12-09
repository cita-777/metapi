CREATE TABLE `resource_identity_operations` (
	`operation_key` text PRIMARY KEY NOT NULL,
	`resource_type` text NOT NULL,
	`resource_id` integer NOT NULL,
	`expected_revision` integer NOT NULL,
	`before_identity` text NOT NULL,
	`after_identity` text NOT NULL,
	`result` text NOT NULL,
	`created_at` text DEFAULT (datetime('now')) NOT NULL
);
--> statement-breakpoint
CREATE INDEX `resource_identity_operations_resource_idx` ON `resource_identity_operations` (`resource_type`,`resource_id`);