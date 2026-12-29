import type { z } from 'zod';
import type { accountIdentitySchema } from '../../shared/accountOperations.js';
import type { accountTokenReassignSchema } from '../../shared/keyAdminContracts.js';

export type AccountIdentityChangeInput = z.output<typeof accountIdentitySchema>;
export type TokenReassignInput = Omit<z.output<typeof accountTokenReassignSchema>, 'id'>;
