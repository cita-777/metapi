import { z } from 'zod';

export const oauthSessionIdSchema = z.uuid();
const session = {
  sessionId: oauthSessionIdSchema,
  provider: z.string().min(1),
  revision: z.int().positive(),
  createdAt: z.iso.datetime(),
  updatedAt: z.iso.datetime(),
  expiresAt: z.iso.datetime(),
};

// 只描述可观察的状态。授权链接、回调参数和上游错误正文都不属于会话事件。
export const oauthSessionSnapshotSchema = z.discriminatedUnion('status', [
  z.strictObject({ ...session, status: z.literal('pending') }),
  z.strictObject({ ...session, status: z.literal('prepared') }),
  z.strictObject({
    ...session, status: z.literal('success'),
    accountId: z.int().positive(), siteId: z.int().positive(), identityRevision: z.int().positive(),
  }),
  z.strictObject({
    ...session, status: z.literal('error'), code: z.enum(['identity_conflict', 'authorization_failed']),
    recovery: z.strictObject({
      accountId: z.int().positive(), identityRevision: z.int().positive(), created: z.boolean(), sessionInvalid: z.boolean(),
    }).optional(),
  }),
]);

export const oauthSessionEventSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('snapshot'), session: oauthSessionSnapshotSchema }),
  z.strictObject({ type: z.literal('not_found') }),
]);

export const oauthSessionSubscriptionSchema = z.strictObject({
  sessionId: oauthSessionIdSchema, afterRevision: z.int().nonnegative().optional(),
});
