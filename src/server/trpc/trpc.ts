import type { AccountTokenServices } from './accountTokens.js';
import type { DownstreamKeyServices } from './downstreamKeys.js';
import type { AccountServices } from './accounts.js';
import type { CheckinServices } from './checkin.js';
import type { OAuthServices } from './oauth.js';
import type { RouteHandlers } from './routes.js';
import { AdminDataError } from '../services/adminDataSupport.js';
import type { AdminDataServices } from './data.js';
import type { PlaygroundServices } from './playground.js';
import type { OperationServices } from './operations.js';
import { initTRPC } from '@trpc/server';
import { ZodError } from 'zod';
import { httpStatusErrorMessage } from '../../shared/httpStatusErrorMessage.js';
import type { BackgroundTaskCursor, BackgroundTaskEvent } from '../../shared/backgroundTaskEvents.js';
import type { RouteDefaults } from '../../shared/routeDefaults.js';
import type { SiteServices } from './sites.js';

export interface AdminContext {
  accountTokens: AccountTokenServices;
  downstreamKeys: DownstreamKeyServices;
  sites: SiteServices;
  accounts: AccountServices;
  checkin: CheckinServices;
  oauth: OAuthServices;
  data: AdminDataServices;
  operations: OperationServices;
  playground: PlaygroundServices;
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

// 仅服务端已分类的本地提示可以跨过错误边界。
export class AdminDiagnostic extends Error {
  constructor(message: string, readonly reason?: string, readonly retryAfterSec?: number) { super(message); }
}

export const trpc = initTRPC.context<AdminContext>().create({
  sse: { ping: { enabled: true, intervalMs: 15_000 } },
  errorFormatter({ shape, error }) {
    const { code, httpStatus } = shape.data;
    // 只转述问题类别。异常原文、字段路径和堆栈都可能包含请求里的凭据。
    const details = code === 'BAD_REQUEST' && error.cause instanceof ZodError
      ? error.cause.issues.map((issue) => issue.code)
      : undefined;
    const domain = error.cause instanceof AdminDiagnostic || error.cause instanceof AdminDataError ? error.cause : null;
    return {
      code: shape.code,
      message: domain?.message ?? httpStatusErrorMessage(httpStatus),
      data: {
        code, httpStatus, details,
        reason: domain instanceof AdminDataError ? domain.code : domain?.reason,
        retryAfterSec: domain instanceof AdminDiagnostic ? domain.retryAfterSec : undefined,
      },
    };
  },
});
