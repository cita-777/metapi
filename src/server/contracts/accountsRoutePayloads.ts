import type { z } from 'zod';
import type { accountLoginSchema } from '../../shared/accountOperations.js';
import type { adminAccountSchemas } from '../../shared/adminAccountSchemas.js';

export type AccountCreatePayload = z.output<typeof adminAccountSchemas.createAccount.body>;
export type AccountLoginPayload = z.output<typeof accountLoginSchema>;
