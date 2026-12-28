import type { z } from 'zod';

export declare const BACKGROUND_TASK_LOG_LIMIT = 200;

export declare const backgroundTaskCursorSchema: z.ZodObject<{
  sinceRevision: z.ZodOptional<z.ZodInt>;
  sinceLogSeq: z.ZodOptional<z.ZodInt>;
}, z.core.$strict>;

export declare const backgroundTaskWatchSchema: z.ZodObject<
  typeof backgroundTaskCursorSchema.shape & { taskId: z.ZodString }, z.core.$strict
>;

export declare const backgroundTaskLogEntrySchema: z.ZodObject<{
  seq: z.ZodInt;
  message: z.ZodString;
  createdAt: z.ZodISODateTime;
}, z.core.$strict>;

export declare const backgroundTaskSnapshotSchema: z.ZodObject<{
  id: z.ZodString;
  revision: z.ZodInt;
  type: z.ZodString;
  title: z.ZodString;
  status: z.ZodEnum<{ pending: 'pending'; running: 'running'; succeeded: 'succeeded'; failed: 'failed' }>;
  message: z.ZodString;
  warning: z.ZodNullable<z.ZodString>;
  error: z.ZodNullable<z.ZodString>;
  result: z.ZodJSONSchema;
  createdAt: z.ZodISODateTime;
  updatedAt: z.ZodISODateTime;
  startedAt: z.ZodNullable<z.ZodISODateTime>;
  finishedAt: z.ZodNullable<z.ZodISODateTime>;
  firstLogSeq: z.ZodNullable<z.ZodInt>;
  lastLogSeq: z.ZodInt;
  logsTruncated: z.ZodBoolean;
}, z.core.$strict>;

export declare const backgroundTaskEventSchema: z.ZodDiscriminatedUnion<[
  z.ZodObject<{
    type: z.ZodLiteral<'snapshot'>;
    snapshot: typeof backgroundTaskSnapshotSchema;
    logs: z.ZodArray<typeof backgroundTaskLogEntrySchema>;
    logGap: z.ZodBoolean;
  }, z.core.$strict>,
  z.ZodObject<{ type: z.ZodLiteral<'not_found'>; taskId: z.ZodString }, z.core.$strict>,
], 'type'>;

export type BackgroundTaskCursor = z.infer<typeof backgroundTaskCursorSchema>;
export type BackgroundTaskLogEntry = z.infer<typeof backgroundTaskLogEntrySchema>;
export type BackgroundTaskSnapshot = z.infer<typeof backgroundTaskSnapshotSchema>;
export type BackgroundTaskEvent = z.infer<typeof backgroundTaskEventSchema>;
export type BackgroundTaskStatus = BackgroundTaskSnapshot['status'];

export declare function isTerminalBackgroundTask(status: BackgroundTaskStatus): boolean;
