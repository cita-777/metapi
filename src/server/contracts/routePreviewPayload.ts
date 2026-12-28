import { routingPresetSchema } from '../../shared/routeDefaults.js';
import { z } from 'zod';
import { conversationProtocols } from '../../shared/tokenRouteContract.js';

const previewChannel = z
  .object({
    id: z.union([z.number().int().positive(), z.string().min(1).max(100)]),
    accountId: z.number().int().positive(),
    tokenId: z.number().int().positive().nullable(),
    oauthRouteUnitId: z.number().int().positive().nullable().optional(),
    sourceModel: z.string().max(500).nullable(),
    priority: z.number().int().nonnegative(),
    sortOrder: z.number().int().nonnegative().optional(),
    weight: z.number().finite().nonnegative(),
    enabled: z.boolean(),
  })
  .strict();
export const routePreviewPayloadSchema = z
  .object({
    route: z
      .object({
        id: z.number().int().positive().optional(),
        modelPattern: z.string().trim().min(1).max(500),
        displayName: z.string().max(500).nullable().optional(),
        modelMapping: z.string().nullable().optional(),
        routeMode: z.enum(['pattern', 'explicit_group']).default('pattern'),
        sourceRouteIds: z.array(z.number().int().positive()).max(500).default([]),
        routingStrategy: z.enum(['weighted', 'round_robin', 'stable_first']).optional(),
        routingPreset: routingPresetSchema.optional(),
        enabled: z.boolean(),
        channels: z.array(previewChannel).max(2000),
      })
      .strict(),
    model: z.string().trim().min(1).max(500),
    protocol: z.enum(conversationProtocols).optional(),
    iterations: z.number().int().min(1).max(1000),
    seed: z.number().int().optional(),
  })
  .strict();
export type RoutePreviewPayload = z.output<typeof routePreviewPayloadSchema>;
