import { z } from 'zod';
import { createPayloadParser } from './payloadParser.js';

const authChangePayloadSchema = z.object({
  oldToken: z.string().optional(),
  newToken: z.string().optional(),
}).passthrough();

const monitorConfigPayloadSchema = z.object({
  ldohCookie: z.union([z.string(), z.null()]).optional(),
}).passthrough();

const oauthStartPayloadSchema = z.object({
  accountId: z.number().int().positive().optional(),
  projectId: z.string().optional(),
  proxyUrl: z.union([z.string(), z.null()]).optional(),
  useSystemProxy: z.boolean().optional(),
  initialStatus: z.enum(['active', 'disabled']).optional(),
  identityChange: z.object({ accountId: z.number().int().positive(), siteId: z.number().int().positive(), expectedRevision: z.number().int().positive() }).optional(),
}).passthrough();

const oauthManualCallbackPayloadSchema = z.object({
  callbackUrl: z.string().optional(),
}).passthrough();

const oauthConnectionProxyPayloadSchema = z.object({
  proxyUrl: z.union([z.string(), z.null()]).optional(),
  useSystemProxy: z.boolean().optional(),
}).passthrough();

const oauthQuotaBatchRefreshPayloadSchema = z.object({
  accountIds: z.array(z.number().int().positive()).optional(),
}).passthrough();

const oauthImportPayloadSchema = z.object({
  data: z.unknown().optional(),
  items: z.array(z.object({}).passthrough()).optional(),
  proxyUrl: z.union([z.string(), z.null()]).optional(),
  useSystemProxy: z.boolean().optional(),
}).passthrough();

const oauthRouteUnitStrategySchema = z.preprocess((value) => {
  if (typeof value !== 'string') return value;
  return value.trim().toLowerCase();
}, z.enum(['round_robin', 'stick_until_unavailable']));

const oauthRouteUnitCreatePayloadSchema = z.object({
  accountIds: z.array(z.number().int().positive()).optional(),
  name: z.string().optional(),
  strategy: oauthRouteUnitStrategySchema.optional(),
}).passthrough();

const oauthRouteUnitUpdatePayloadSchema = z.object({
  name: z.string().optional(),
  strategy: oauthRouteUnitStrategySchema.optional(),
}).passthrough();

const updateCenterConfigPayloadSchema = z.object({
  enabled: z.boolean().optional(),
  channel: z.enum(['stable', 'development']).optional(),
  autoCheck: z.boolean().optional(),
}).strict();

const updateCenterCheckPayloadSchema = z.object({}).strict();

const updateCenterDeployPayloadSchema = z.object({
  targetVersion: z.string().optional(),
  // `targetTag` was the name used by the old API.  Accept it only as a
  // transport compatibility alias; the route always normalizes it to a
  // release version before invoking the local updater.
  targetTag: z.string().optional(),
}).strict();

const updateCenterRollbackPayloadSchema = z.object({
  targetVersion: z.string().optional(),
  // `targetRevision` remains a read-only compatibility alias for clients
  // that have not yet renamed their request field.
  targetRevision: z.string().optional(),
}).strict();

export type AuthChangePayload = z.output<typeof authChangePayloadSchema>;
export type MonitorConfigPayload = z.output<typeof monitorConfigPayloadSchema>;
export type OauthConnectionRebindPayload = z.output<typeof oauthConnectionProxyPayloadSchema>;
export type OauthConnectionProxyUpdatePayload = z.output<typeof oauthConnectionProxyPayloadSchema>;
export type OauthImportPayload = z.output<typeof oauthImportPayloadSchema>;
export type OauthManualCallbackPayload = z.output<typeof oauthManualCallbackPayloadSchema>;
export type OauthQuotaBatchRefreshPayload = z.output<typeof oauthQuotaBatchRefreshPayloadSchema>;
export type OauthRouteUnitCreatePayload = z.output<typeof oauthRouteUnitCreatePayloadSchema>;
export type OauthRouteUnitUpdatePayload = z.output<typeof oauthRouteUnitUpdatePayloadSchema>;
export type OauthStartPayload = z.output<typeof oauthStartPayloadSchema>;
export type UpdateCenterConfigPayload = z.output<typeof updateCenterConfigPayloadSchema>;
export type UpdateCenterCheckPayload = z.output<typeof updateCenterCheckPayloadSchema>;
export type UpdateCenterDeployPayload = z.output<typeof updateCenterDeployPayloadSchema>;
export type UpdateCenterRollbackPayload = z.output<typeof updateCenterRollbackPayloadSchema>;

function formatSupportRoutePayloadError(error: z.ZodError): string {
  const firstIssue = error.issues[0];
  if (firstIssue.code === 'unrecognized_keys') {
    const keys = firstIssue.keys;
    const removedKey = keys.find((key) => [
      'source',
      'targetDigest',
      'helperBaseUrl',
      'namespace',
      'releaseName',
      'chartRef',
      'imageRepository',
    ].includes(key));
    if (removedKey) return `字段 ${removedKey} 已移除，请使用官方 Release 版本。`;
    const firstUnknownKey = keys[0];
    if (firstUnknownKey) return `字段 ${firstUnknownKey} 不受支持。`;
  }
  const [firstPath] = firstIssue.path;
  if (!firstPath) {
    return '请求体必须是对象';
  }
  if (firstPath === 'oldToken') {
    return 'Invalid oldToken. Expected string.';
  }
  if (firstPath === 'newToken') {
    return 'Invalid newToken. Expected string.';
  }
  if (firstPath === 'ldohCookie') {
    return 'Invalid ldohCookie. Expected string or null.';
  }
  if (firstPath === 'accountId') {
    return 'Invalid accountId. Expected positive number.';
  }
  if (firstPath === 'projectId') {
    return 'Invalid projectId. Expected string.';
  }
  if (firstPath === 'proxyUrl') {
    return 'Invalid proxyUrl. Expected string or null.';
  }
  if (firstPath === 'useSystemProxy') {
    return 'Invalid useSystemProxy. Expected boolean.';
  }
  if (firstPath === 'accountIds') {
    return 'Invalid accountIds. Expected positive number array.';
  }
  if (firstPath === 'name') {
    return 'Invalid name. Expected string.';
  }
  if (firstPath === 'strategy') {
    return 'Invalid strategy. Expected round_robin/stick_until_unavailable.';
  }
  if (firstPath === 'callbackUrl') {
    return 'Invalid callbackUrl. Expected string.';
  }
  if (firstPath === 'data') {
    return 'Invalid data. Expected object.';
  }
  if (firstPath === 'items') {
    return 'Invalid items. Expected object array.';
  }
  if (firstPath === 'enabled') {
    return 'Invalid enabled. Expected boolean.';
  }
  if (firstPath === 'channel') {
    return 'Invalid channel. Expected stable or development.';
  }
  if (firstPath === 'autoCheck') {
    return 'Invalid autoCheck. Expected boolean.';
  }
  if (firstPath === 'source' || firstPath === 'targetDigest') {
    return `字段 ${firstPath} 已移除，请使用官方 Release 版本。`;
  }
  if (firstPath === 'targetVersion') {
    return 'Invalid targetVersion. Expected string.';
  }
  if (firstPath === 'targetTag') return 'Invalid targetTag. Expected string.';
  if (firstPath === 'targetRevision') {
    return 'Invalid targetRevision. Expected string.';
  }
  return 'Invalid support route payload.';
}

const parserOptions = { formatError: formatSupportRoutePayloadError };

export const parseAuthChangePayload = createPayloadParser(authChangePayloadSchema, parserOptions);
export const parseMonitorConfigPayload = createPayloadParser(monitorConfigPayloadSchema, parserOptions);
export const parseOauthStartPayload = createPayloadParser(oauthStartPayloadSchema, parserOptions);
export const parseOauthManualCallbackPayload = createPayloadParser(oauthManualCallbackPayloadSchema, parserOptions);
export const parseOauthConnectionRebindPayload = createPayloadParser(oauthConnectionProxyPayloadSchema, parserOptions);
export const parseOauthConnectionProxyUpdatePayload = createPayloadParser(oauthConnectionProxyPayloadSchema, parserOptions);
export const parseOauthQuotaBatchRefreshPayload = createPayloadParser(oauthQuotaBatchRefreshPayloadSchema, parserOptions);
export const parseOauthImportPayload = createPayloadParser(oauthImportPayloadSchema, parserOptions);
export const parseOauthRouteUnitCreatePayload = createPayloadParser(oauthRouteUnitCreatePayloadSchema, parserOptions);
export const parseOauthRouteUnitUpdatePayload = createPayloadParser(oauthRouteUnitUpdatePayloadSchema, parserOptions);
export const parseUpdateCenterConfigPayload = createPayloadParser(updateCenterConfigPayloadSchema, parserOptions);
export const parseUpdateCenterCheckPayload = createPayloadParser(updateCenterCheckPayloadSchema, parserOptions);
export const parseUpdateCenterDeployPayload = createPayloadParser(updateCenterDeployPayloadSchema, parserOptions);
export const parseUpdateCenterRollbackPayload = createPayloadParser(updateCenterRollbackPayloadSchema, parserOptions);
