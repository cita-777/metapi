import { z } from 'zod';

export const routingPresetSchema = z.enum(['balanced', 'stable', 'cost']);
export const routeDefaultsSchema = z.strictObject({ preset: routingPresetSchema });
export type RouteDefaults = z.output<typeof routeDefaultsSchema>;
