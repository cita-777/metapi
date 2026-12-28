import { initTRPC } from '@trpc/server';
import { ZodError } from 'zod';
import { httpStatusErrorMessage } from '../../shared/httpStatusErrorMessage.js';
import type { RouteDefaults } from '../../shared/routeDefaults.js';

export interface AdminContext {
  requestId: string;
  clientIp: string;
  readRouteDefaults(): Promise<RouteDefaults>;
}

export const trpc = initTRPC.context<AdminContext>().create({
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
