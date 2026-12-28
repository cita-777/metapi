import { z } from 'zod';

export const BACKGROUND_TASK_LOG_LIMIT = 200;
const statusSchema = z.enum(['pending', 'running', 'succeeded', 'failed']);

export const backgroundTaskCursorSchema = z.strictObject({
  sinceRevision: z.int().nonnegative().optional(),
  sinceLogSeq: z.int().nonnegative().optional(),
});

export const backgroundTaskLogEntrySchema = z.strictObject({
  seq: z.int().positive(),
  message: z.string(),
  createdAt: z.iso.datetime(),
});

export const backgroundTaskSnapshotSchema = z.strictObject({
  id: z.string().min(1),
  revision: z.int().positive(),
  type: z.string(),
  title: z.string(),
  status: statusSchema,
  message: z.string(),
  warning: z.string().nullable(),
  error: z.string().nullable(),
  result: z.json(),
  createdAt: z.iso.datetime(),
  updatedAt: z.iso.datetime(),
  startedAt: z.iso.datetime().nullable(),
  finishedAt: z.iso.datetime().nullable(),
  firstLogSeq: z.int().positive().nullable(),
  lastLogSeq: z.int().nonnegative(),
  logsTruncated: z.boolean(),
}).refine(task => (
  (task.status === 'pending') === (task.startedAt === null)
  && isTerminalBackgroundTask(task.status) === (task.finishedAt !== null)
  && (task.status === 'failed') === (task.error !== null)
  && (task.status === 'succeeded' || (task.result === null && task.warning === null))
  && (task.firstLogSeq === null ? task.lastLogSeq === 0 : task.firstLogSeq <= task.lastLogSeq)
  && task.logsTruncated === ((task.firstLogSeq ?? 0) > 1)
));

export const backgroundTaskEventSchema = z.discriminatedUnion('type', [
  z.strictObject({
    type: z.literal('snapshot'),
    snapshot: backgroundTaskSnapshotSchema,
    // 只发送游标之后的日志。历史淘汰过日志不一定意味着本次订阅缺失了日志。
    logs: z.array(backgroundTaskLogEntrySchema).max(BACKGROUND_TASK_LOG_LIMIT),
    logGap: z.boolean(),
  }).refine(({ snapshot, logs, logGap }) => (
    (!logGap || (snapshot.logsTruncated && logs[0]?.seq === snapshot.firstLogSeq))
    && logs.every((log, index) => (
      snapshot.firstLogSeq !== null && log.seq >= snapshot.firstLogSeq
      && log.seq === snapshot.lastLogSeq - logs.length + index + 1
    ))
  )),
  z.strictObject({ type: z.literal('not_found'), taskId: z.string() }),
]);

export type BackgroundTaskCursor = z.infer<typeof backgroundTaskCursorSchema>;
export type BackgroundTaskLogEntry = z.infer<typeof backgroundTaskLogEntrySchema>;
export type BackgroundTaskSnapshot = z.infer<typeof backgroundTaskSnapshotSchema>;
export type BackgroundTaskEvent = z.infer<typeof backgroundTaskEventSchema>;
export type BackgroundTaskStatus = z.infer<typeof statusSchema>;

export function isTerminalBackgroundTask(status: BackgroundTaskStatus): boolean {
  return status === 'succeeded' || status === 'failed';
}
