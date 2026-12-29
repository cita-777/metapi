import type { RouteHandlers } from './routes.js';
import { initTRPC } from '@trpc/server';
import { ZodError } from 'zod';
import { httpStatusErrorMessage } from '../../shared/httpStatusErrorMessage.js';
import type { BackgroundTaskCursor, BackgroundTaskEvent } from '../../shared/backgroundTaskEvents.js';
import type { RouteDefaults } from '../../shared/routeDefaults.js';

export interface AdminContext {
  requestId: string;
  routes: RouteHandlers;
  clientIp: string;
  retryAfter?(seconds: number): void;
  canObserveTasks(): boolean;
  subscribeToBackgroundTask(
    taskId: string,
    listener: (event: BackgroundTaskEvent) => Promise<void>,
    options: BackgroundTaskCursor & { signal?: AbortSignal; onComplete: () => void },
  ): () => void;
  readRouteDefaults(): Promise<RouteDefaults>;
}

export const trpc = initTRPC.context<AdminContext>().create({
  sse: { ping: { enabled: true, intervalMs: 15_000 } },
  errorFormatter({ shape, error }) {
    const { code, httpStatus } = shape.data;
    // 只转述问题类别。异常原文、字段路径和堆栈都可能包含请求里的凭据。
    const details = code === 'BAD_REQUEST' && error.cause instanceof ZodError
      ? error.cause.issues.map((issue) => issue.code)
      : undefined;
    return {
      code: shape.code,
      message: httpStatusErrorMessage(httpStatus),
      data: { code, httpStatus, details },
    };
  },
});
