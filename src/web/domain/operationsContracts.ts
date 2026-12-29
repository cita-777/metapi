import { z } from 'zod';
export type SiteProbeDetail = import('../../shared/generated/adminHttp.js').AdminHttpOperations['probeSite']['responses'][200]['details'][number];
export type { CheckinLog as CheckinItem } from '../../shared/checkinAdminContracts.js';
export type { EventRecord as EventItem, Announcement as AnnouncementItem } from '../../shared/adminDataContract.js';
export {
  runtimeSettingsSchema, webdavSchema, notificationResultSchema,
  type RuntimeSettingsView, type ImportResult,
} from '../../shared/operationResults.js';
export { runtimeSettingsPatchSchema } from '../../shared/adminOperations.js';

export function parseContract<T>(schema: z.ZodType<T>, value: unknown, message: string): T {
  const result = schema.safeParse(value);
  if (!result.success) throw new Error(message, { cause: result.error });
  return result.data;
}
