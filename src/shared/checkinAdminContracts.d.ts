import type { z } from 'zod';

type Contract<T> = z.ZodType<T, T>;
type CheckinStatus = 'success' | 'skipped' | 'failed';
export type CheckinLogsQuery = {
  limit: number; offset: number; accountId?: number; siteId?: number;
  q: string; status: CheckinStatus | 'all'; from?: string; to?: string; includeDetached: boolean;
};
export type CheckinLogsQueryInput = Pick<CheckinLogsQuery, 'from' | 'to'> & {
  limit?: number | string; offset?: number | string; accountId?: number | string; siteId?: number | string;
  q?: string; status?: CheckinStatus | 'all'; includeDetached?: boolean | '0' | '1' | 'false' | 'true';
};
export const listCheckinLogsQuerySchema: z.ZodObject<{
  [K in keyof CheckinLogsQuery]-?: z.ZodType<CheckinLogsQuery[K], CheckinLogsQueryInput[K]>;
}, z.core.$strict>;
export function checkinLogSecondBoundary(value: string | undefined): string | undefined;
export type CheckinLog = {
  id: number; accountId: number | null; accountName: string | null; siteId: number | null; siteName: string | null;
  identityRevision: number | null; status: CheckinStatus; message: string | null; reward: string | null;
  presetId: string | null; presetLabel: string | null; outcomeLabel: string;
  rewardKind: 'balance' | 'points' | 'welfare' | 'expiring' | null;
  verificationState: 'verified' | 'unverified' | 'not_applicable' | null;
  balanceReward: number; createdAt: string | null; canRetry: boolean;
};
type Counts = Record<CheckinStatus, number>;
export type CheckinRetryTarget = { logId: number; accountId: number; identityRevision: number };
export const checkinLogSchema: Contract<CheckinLog>;
export const listCheckinLogsPageSchema: Contract<{
  items: CheckinLog[]; total: number; limit: number; offset: number;
  summary: Counts; retryTargets: CheckinRetryTarget[]; retryLimitReached: boolean;
}>;
export const checkinLogOperation: {
  method: 'GET'; path: '/api/checkin/logs'; query: typeof listCheckinLogsQuerySchema; response: typeof listCheckinLogsPageSchema;
};
export const checkinTriggerSchema: Contract<{ accountId: number } | { accountIds?: number[] } | { retryTargets: CheckinRetryTarget[] }>;
export const checkinScheduleSchema: Contract<
  { mode: 'cron'; cron: string } | { mode: 'interval'; intervalHours: number }
>;
export const checkinScheduleResultSchema: Contract<z.output<typeof checkinScheduleSchema> & {
  committed: true; application: 'applied' | 'pending'; serverTimeZone: string;
}>;
export const checkinTaskResultSchema: Contract<{
  results: Array<{ accountId: number; status: CheckinStatus; message: string }>;
  summary: Counts & { total: number };
}>;
