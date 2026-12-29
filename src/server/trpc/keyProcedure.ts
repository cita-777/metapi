import { TRPCError } from '@trpc/server';
import type { z } from 'zod';
import { trpc } from './trpc.js';

export type Operation<I extends z.ZodType, O extends z.ZodType> =
  (input: z.output<I>, signal?: AbortSignal) => Promise<z.output<O>>;

// 管理端 hook 已完成首次鉴权。开始写入前和返回明文前还要确认同一管理身份仍有效。
export const keyProcedure = trpc.procedure.use(({ ctx, next }) => {
  if (!ctx.canObserveTasks()) throw new TRPCError({ code: 'FORBIDDEN' });
  return next();
});
