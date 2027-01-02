import { routingPresetSchema, type RouteDefaults } from '../../shared/routeDefaults.js';
import { eq } from 'drizzle-orm';
import { z } from 'zod';
import { db, schema } from '../db/index.js';
import { parseSettingValue } from '../db/upsertSetting.js';
import { config } from '../config.js';
import { normalizeRouteRoutingStrategy } from './routeRoutingStrategy.js';
import type {
  RouteRoutingConfig,
  RoutingPreset,
  RoutingStrategy,
  RoutingWeights,
} from '../../shared/routingManagement.js';

const routingConfigSchema = z
  .object({
    version: z.literal(1),
    preset: z.literal('cost'),
    weights: z
      .object({
        baseWeightFactor: z.number().positive().finite(),
        valueScoreFactor: z.number().positive().finite(),
        costWeight: z.literal(1),
        balanceWeight: z.literal(0),
        usageWeight: z.literal(0),
      })
      .strict(),
  })
  .strict();

export function parseRouteRoutingConfig(
  value: string | null | undefined,
): RouteRoutingConfig | null {
  if (!value) return null;
  try {
    const result = routingConfigSchema.safeParse(JSON.parse(value));
    return result.success ? result.data : null;
  } catch {
    return null;
  }
}

export function resolveEffectiveRoutingWeights(
  routingConfig: string | null | undefined,
  globalWeights: RoutingWeights = config.routingWeights,
): RoutingWeights {
  return parseRouteRoutingConfig(routingConfig)?.weights ?? globalWeights;
}

type RoutingInput = { routingPreset?: RoutingPreset; routingStrategy?: string };

export function resolveRoutingPreset(
  input: RoutingInput,
  defaultPreset: RoutingPreset = 'balanced',
  weights: RoutingWeights = config.routingWeights,
): { routingStrategy: RoutingStrategy; routingConfig: string | null } {
  const preset =
    input.routingPreset ?? (input.routingStrategy === undefined ? defaultPreset : undefined);
  const strategy = preset === 'stable' ? 'stable_first' : 'weighted';
  if (preset && input.routingStrategy !== undefined && input.routingStrategy !== strategy)
    throw new Error('routingPreset 与 routingStrategy 不匹配');
  if (!preset) {
    if (
      input.routingStrategy !== 'weighted' &&
      input.routingStrategy !== 'stable_first' &&
      input.routingStrategy !== 'round_robin'
    )
      throw new Error('无效的 routingStrategy');
    return { routingStrategy: input.routingStrategy, routingConfig: null };
  }
  if (preset !== 'cost') return { routingStrategy: strategy, routingConfig: null };
  const positive = (value: number) => (Number.isFinite(value) && value > 0 ? value : 0.5);
  const override: RouteRoutingConfig = {
    version: 1,
    preset: 'cost',
    weights: {
      baseWeightFactor: positive(weights.baseWeightFactor),
      valueScoreFactor: positive(weights.valueScoreFactor),
      costWeight: 1,
      balanceWeight: 0,
      usageWeight: 0,
    },
  };
  return { routingStrategy: 'weighted', routingConfig: JSON.stringify(override) };
}

export function resolveUpdatedRouteRouting(
  input: RoutingInput,
  stored: Pick<typeof schema.tokenRoutes.$inferSelect, 'routingStrategy' | 'routingConfig'>,
) {
  const current = { routingStrategy: normalizeRouteRoutingStrategy(stored.routingStrategy), routingConfig: stored.routingConfig };
  if (input.routingPreset === undefined && input.routingStrategy === undefined) return current;
  const next = resolveRoutingPreset(input);
  // V2 草稿保存和预览均会重传当前预设，沿用创建时的有效成本权重。
  if (input.routingPreset === 'cost' && current.routingStrategy === 'weighted' && parseRouteRoutingConfig(current.routingConfig)) return current;
  return next;
}

export async function resolveNewRouteRouting(input: RoutingInput = {}, database = db) {
  if (input.routingPreset !== undefined || input.routingStrategy !== undefined)
    return resolveRoutingPreset(input);
  const row: { value: string | null } | undefined = await database
    .select({ value: schema.settings.value })
    .from(schema.settings)
    .where(eq(schema.settings.key, 'default_route_preset'))
    .get();
  const value = parseSettingValue(row?.value ?? null);
  if (value === null || (typeof value === 'string' && !value.trim())) return resolveRoutingPreset(input);
  const preset = routingPresetSchema.safeParse(value);
  if (!preset.success) throw new Error('默认路由预设无效');
  return resolveRoutingPreset(input, preset.data);
}

export async function readRouteDefaults(): Promise<RouteDefaults> {
  const routing = await resolveNewRouteRouting();
  return { preset: routing.routingConfig ? 'cost' : routing.routingStrategy === 'stable_first' ? 'stable' : 'balanced' };
}
