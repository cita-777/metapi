import type { AccountServices } from './accounts.js';
import type { OAuthServices } from './oauth.js';
import type { RouteHandlers } from './routes.js';
import { initTRPC } from '@trpc/server';
import { ZodError } from 'zod';
import { httpStatusErrorMessage } from '../../shared/httpStatusErrorMessage.js';
import type { BackgroundTaskCursor, BackgroundTaskEvent } from '../../shared/backgroundTaskEvents.js';
import type { RouteDefaults } from '../../shared/routeDefaults.js';
import type { SiteServices } from './sites.js';

export interface AdminContext {
  sites: SiteServices;
  accounts: AccountServices;
  oauth: OAuthServices;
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

// 只接受服务已归类、完全由本地文案组成的诊断。
export class AdminDiagnostic extends Error {
  constructor(message: string, readonly reason?: string) { super(message); }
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
      message: error.cause instanceof AdminDiagnostic ? error.cause.message : httpStatusErrorMessage(httpStatus),
      data: { code, httpStatus, details, reason: error.cause instanceof AdminDiagnostic ? error.cause.reason : undefined },
    };
  },
});
