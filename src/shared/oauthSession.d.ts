import type { z } from 'zod';

export type OAuthSessionSnapshot = {
  sessionId: string;
  provider: string;
  revision: number;
  createdAt: string;
  updatedAt: string;
  expiresAt: string;
} & (
  | { status: 'pending' }
  | { status: 'prepared' }
  | { status: 'success'; accountId: number; siteId: number; identityRevision: number }
  | { status: 'error'; code: 'identity_conflict' | 'authorization_failed';
      recovery?: { accountId: number; identityRevision: number; created: boolean; sessionInvalid: boolean } }
);
export type OAuthSessionEvent = { type: 'snapshot'; session: OAuthSessionSnapshot } | { type: 'not_found' };
export type OAuthSessionSubscription = { sessionId: string; afterRevision?: number };
export declare const oauthSessionIdSchema: z.ZodUUID;
export declare const oauthSessionSnapshotSchema: z.ZodType<OAuthSessionSnapshot, OAuthSessionSnapshot>;
export declare const oauthSessionEventSchema: z.ZodType<OAuthSessionEvent, OAuthSessionEvent>;
export declare const oauthSessionSubscriptionSchema: z.ZodType<OAuthSessionSubscription, OAuthSessionSubscription>;
