ALTER TABLE `proxy_video_tasks` ADD `owner_type` text DEFAULT 'global_proxy_token' NOT NULL;--> statement-breakpoint
ALTER TABLE `proxy_video_tasks` ADD `owner_id` text DEFAULT 'global' NOT NULL;