import { z } from 'zod';

import type { accountIdentitySchema } from '../../shared/accountOperations.js';

const tokenReassign = z.object({
  accountId: z.number().int().positive(),
  token: z.string().trim().min(1),
  expectedRevision: z.number().int().positive(),
  targetIdentityRevision: z.number().int().positive(),
  operationKey: z.string().uuid(),
});

export type AccountIdentityChangeInput = z.output<typeof accountIdentitySchema>;
export type TokenReassignInput = z.output<typeof tokenReassign>;
export const parseTokenReassign = (body: unknown) => tokenReassign.safeParse(body);
