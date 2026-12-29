import { z } from 'zod';
import { createPayloadParser } from './payloadParser.js';

const authChangePayloadSchema = z.object({
  oldToken: z.string().optional(),
  newToken: z.string().optional(),
}).passthrough();

const monitorConfigPayloadSchema = z.object({
  ldohCookie: z.union([z.string(), z.null()]).optional(),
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
    return '旧令牌格式无效，应为字符串';
  }
  if (firstPath === 'newToken') {
    return '新令牌格式无效，应为字符串';
  }
  if (firstPath === 'ldohCookie') {
    return 'LDOH Cookie 格式无效，应为字符串或空值';
  }
  if (firstPath === 'enabled') {
    return '启用状态无效，应为布尔值';
  }
  if (firstPath === 'channel') {
    return '发布通道无效，仅支持 stable 或 development';
  }
  if (firstPath === 'autoCheck') {
    return '自动检查更新开关无效，应为布尔值';
  }
  if (firstPath === 'source' || firstPath === 'targetDigest') {
    return `字段 ${firstPath} 已移除，请使用官方 Release 版本。`;
  }
  if (firstPath === 'targetVersion') {
    return '目标版本格式无效，应为字符串';
  }
  if (firstPath === 'targetTag') return '目标标签格式无效，应为字符串';
  if (firstPath === 'targetRevision') {
    return '目标修订版本格式无效，应为字符串';
  }
  return '请求参数无效';
}

const parserOptions = { formatError: formatSupportRoutePayloadError };

export const parseAuthChangePayload = createPayloadParser(authChangePayloadSchema, parserOptions);
export const parseMonitorConfigPayload = createPayloadParser(monitorConfigPayloadSchema, parserOptions);
export const parseUpdateCenterConfigPayload = createPayloadParser(updateCenterConfigPayloadSchema, parserOptions);
export const parseUpdateCenterCheckPayload = createPayloadParser(updateCenterCheckPayloadSchema, parserOptions);
export const parseUpdateCenterDeployPayload = createPayloadParser(updateCenterDeployPayloadSchema, parserOptions);
export const parseUpdateCenterRollbackPayload = createPayloadParser(updateCenterRollbackPayloadSchema, parserOptions);
