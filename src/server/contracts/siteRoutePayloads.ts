import { z } from 'zod';
import { createPayloadParser } from './payloadParser.js';
import { batchActionPayloadSchema, configUrlText, modelsPayloadSchema } from './sharedPayloadSchemas.js';

const requiredTrimmedString = z.string().trim().min(1);
const unknownField = z.unknown().optional();

const siteCreatePayloadSchema = z.object({
  name: requiredTrimmedString,
  url: configUrlText.min(1),
  platform: z.string().trim().optional(),
  initializationPresetId: z.union([z.string(), z.null()]).optional(),
  proxyUrl: unknownField,
  useSystemProxy: unknownField,
  customHeaders: unknownField,
  customHeadersOverrideRequestHeaders: unknownField,
  externalCheckinUrl: unknownField,
  checkinPreset: unknownField,
  status: unknownField,
  isPinned: unknownField,
  sortOrder: unknownField,
  globalWeight: unknownField,
  maxConcurrency: unknownField,
}).passthrough();

const siteUpdatePayloadSchema = z.object({
  name: requiredTrimmedString.optional(),
  url: configUrlText.min(1).optional(),
  platform: requiredTrimmedString.optional(),
  proxyUrl: unknownField,
  useSystemProxy: unknownField,
  customHeaders: unknownField,
  customHeadersOverrideRequestHeaders: unknownField,
  externalCheckinUrl: unknownField,
  checkinPreset: unknownField,
  status: unknownField,
  isPinned: unknownField,
  sortOrder: unknownField,
  globalWeight: unknownField,
  maxConcurrency: unknownField,
}).passthrough();

const siteDetectPayloadSchema = z.object({
  url: configUrlText.min(1),
}).passthrough();

export type SiteBatchPayload = z.output<typeof batchActionPayloadSchema>;
export type SiteCreatePayload = z.output<typeof siteCreatePayloadSchema>;
export type SiteDetectPayload = z.output<typeof siteDetectPayloadSchema>;
export type SiteDisabledModelsPayload = z.output<typeof modelsPayloadSchema>;
export type SiteUpdatePayload = z.output<typeof siteUpdatePayloadSchema>;

function normalizeSitePayloadInput(input: unknown): unknown {
  if (input === undefined) return {};
  if (input && typeof input === 'object' && !Array.isArray(input)) return input;
  return null;
}

function formatSitePayloadError(error: z.ZodError): string {
  const [firstPath] = error.issues[0].path;
  if (firstPath === 'name') {
    return 'Invalid name. Expected non-empty string.';
  }
  if (firstPath === 'url') {
    if (error.issues[0].code === 'too_big') return error.issues[0].message;
    return 'Invalid url. Expected non-empty string.';
  }
  if (firstPath === 'platform') {
    return 'Invalid platform. Expected string.';
  }
  if (firstPath === 'ids') {
    return 'Invalid ids. Expected number[].';
  }
  if (firstPath === 'action') {
    return 'Invalid action. Expected string.';
  }
  if (firstPath === 'models') {
    return 'Invalid models. Expected string[].';
  }
  return 'Invalid site payload.';
}

const parserOptions = { formatError: formatSitePayloadError, normalizeInput: normalizeSitePayloadInput };

export const parseSiteCreatePayload = createPayloadParser(siteCreatePayloadSchema, parserOptions);
export const parseSiteUpdatePayload = createPayloadParser(siteUpdatePayloadSchema, parserOptions);
export const parseSiteBatchPayload = createPayloadParser(batchActionPayloadSchema, parserOptions);
export const parseSiteDisabledModelsPayload = createPayloadParser(modelsPayloadSchema, parserOptions);
export const parseSiteDetectPayload = createPayloadParser(siteDetectPayloadSchema, parserOptions);
