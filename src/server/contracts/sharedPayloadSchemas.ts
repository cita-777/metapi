import { z } from 'zod';

export const batchActionPayloadSchema = z.object({
  ids: z.array(z.number().int().positive()).optional(),
  action: z.string().optional(),
}).passthrough();

export const modelsPayloadSchema = z.object({
  models: z.array(z.string()).optional(),
}).passthrough();
