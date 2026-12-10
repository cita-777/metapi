import { z } from 'zod';

const identityChange = z.object({
  siteId: z.number().int().positive(),
  credentialMode: z.enum(['session', 'apikey']),
  accessToken: z.string().trim().min(1),
  platformUserId: z.number().int().positive().optional(),
  proxyUrl: z.string().nullable().optional(),
  expectedRevision: z.number().int().positive(),
  operationKey: z.string().uuid(),
});

const tokenReassign = z.object({
  accountId: z.number().int().positive(),
  token: z.string().trim().min(1),
  expectedRevision: z.number().int().positive(),
  targetIdentityRevision: z.number().int().positive(),
  operationKey: z.string().uuid(),
});

export type AccountIdentityChangeInput = z.output<typeof identityChange>;
export type TokenReassignInput = z.output<typeof tokenReassign>;
export const parseAccountIdentityChange = (body: unknown) => identityChange.safeParse(body);
export const parseTokenReassign = (body: unknown) => tokenReassign.safeParse(body);

const coverageRefresh = z.object({ expectedRevision: z.number().int().positive() });
export const parseIdentityCoverageRefresh = (body: unknown) => coverageRefresh.safeParse(body);
