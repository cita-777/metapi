ALTER TABLE "checkin_logs" ADD COLUMN "reward_details" JSONB;
ALTER TABLE "sites" ADD COLUMN "checkin_config" JSONB;
