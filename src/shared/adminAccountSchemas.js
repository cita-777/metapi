import { z } from 'zod';
import { oauthSessionIdSchema, oauthSessionSnapshotSchema } from './oauthSession.js';

const id = z.int().positive();
const count = z.int().nonnegative();
const text = z.string().trim().min(1);
const maxUrlLength = 8192;
const httpUrl = z.url({ protocol: /^https?$/ }).max(maxUrlLength).refine((value) => {
  try {
    const url = new URL(value);
    return !url.username && !url.password;
  } catch {
    return false;
  }
});
const proxyUrl = z.url({ protocol: /^(?:https?|socks(?:4a?|5h?)?)$/ }).nullable().optional();
const status = z.enum(['active', 'disabled']);
const accountStatus = z.enum(['active', 'disabled', 'expired']);
const credentialMode = z.enum(['auto', 'apikey', 'session']);
const probeScope = z.enum(['single', 'all']);
const idParams = z.strictObject({ id });
const accountParams = z.strictObject({ accountId: id });
const sessionParams = z.strictObject({ sessionId: oauthSessionIdSchema });
const empty = z.strictObject({});
const detectionBase = { detectedAt: text, accountId: id.nullable() };
const detection = z.union([
  z.strictObject({ ...detectionBase, state: z.literal('matched'), presetId: text }),
  z.strictObject({ ...detectionBase, state: z.literal('ambiguous'), candidates: z.array(text) }),
  z.strictObject({ ...detectionBase, state: z.enum(['unknown', 'needs_login', 'blocked', 'temporary_failure']) }),
]);
// 站点地址会回显到列表。凭据只能放在代理和请求头等只写字段。
const siteUrl = httpUrl.refine(value => {
  try {
    const url = new URL(value);
    return !url.search && !url.hash;
  } catch {
    return false;
  }
});
// 手动签到跳转到浏览器。只接受页面路径和简单导航参数，不能把授权回调或不透明片段当作路由公开。
const navigationParam = /^(?:action|from|lang|locale|mode|page|section|tab|type|view)$/i;
const credentialPrefix = /(?:\b|_)(?:sk-|sess-|nap_|AIza|eyJ[\w-]*\.)/i;
const credentialPath = /\/(?:auth(?:orization)?|(?:access|auth|refresh|id|session)?[-_]?token|(?:api[-_]?)?key|session|password|secret|code)\//i;
const credentialName = /^(?:private|secret|token|credential|password|key|auth(?:orization)?|session)$/i;
const checkinPageName = /^(?:daily[-_])?(?:check|sign)[-_]?in$/i;
function hasBasicCredential(value) {
  // 按 basic 标记分段，避免多次解码同一段路径。分隔符本身也可能出现在 Base64 中。
  for (const part of value.split(/(?:\b|_)basic(?=[-_/])/i).slice(1)) {
    const [encoded] = part.slice(1).split(/[^\w/-]/, 1);
    const base64 = encoded.replaceAll('-', '+').replaceAll('_', '/');
    const bytes = atob(base64.length % 4 === 1 ? base64.slice(0, -1) : base64);
    if (!bytes.includes(':')) continue;
    // 只认文本形式的 user:pass 前缀。普通单词也可能解出冒号，后面却是无效字节。
    const text = new TextDecoder().decode(Uint8Array.from(bytes, char => char.charCodeAt(0)));
    if (/^[^:\uFFFD]+:|^:[^\uFFFD]/.test(text)) return true;
  }
  return false;
}
function hasCredentialValue(value) {
  if (credentialPrefix.test(value) || hasBasicCredential(value)) return true;
  // 用前瞻保留分隔符和后续单词，让 bearer_bearer/... 中的第二个标记也能匹配。
  for (const [, word] of value.matchAll(/(?:\b|_)bearer(?=[-_/]([\w.~-]+))/gi)) {
    // Bearer 没有固定编码。带分隔符时只放行完整的签到页名称，不能只匹配前缀。
    if (checkinPageName.test(word)) continue;
    if (!/^[A-Z]?[a-z]{1,15}$/.test(word) || credentialName.test(word)) return true;
  }
  return false;
}
function isCheckinRoute(path, params) {
  const decoded = decodeURIComponent(path);
  if (!/^\/(?!\/)[\p{L}\p{N}._~/-]*$/u.test(decoded) || credentialPath.test(decoded) || hasCredentialValue(decoded)) return false;
  for (const [key, value] of params) {
    if (!navigationParam.test(key) || !/^[\p{L}\p{N}_-]{1,64}$/u.test(value) || hasCredentialValue(value)) return false;
  }
  return true;
}

export const externalCheckinUrlSchema = httpUrl.refine(value => {
  try {
    const url = new URL(value);
    if (url.href.length > maxUrlLength || credentialPrefix.test(url.hostname)) return false;
    if (url.hostname.split('.').some(hasCredentialValue)) return false;
    // URL 会把主机名转为小写，改变凭据特征。补查原文时也要把主机名和后面的路径分开。
    const originalHost = /^[^:]+:[/\\]*([^/?#\\]+)/.exec(value)?.[1];
    if (originalHost && originalHost !== url.host && decodeURIComponent(originalHost).split('.').some(hasCredentialValue)) return false;
    if (!isCheckinRoute(url.pathname, url.searchParams)) return false;
    if (!url.hash) return true;
    const route = /^#!?(\/[^?]*)(?:\?(.*))?$/.exec(url.hash);
    return !!route && isCheckinRoute(route[1], new URLSearchParams(route[2]));
  } catch {
    return false;
  }
});
const siteBase = { id, name: text, url: httpUrl, platform: text, status };
const siteSettings = {
  useSystemProxy: z.boolean(), externalCheckinUrl: externalCheckinUrlSchema.nullable(), checkinPreset: z.string().min(1),
  customHeadersOverrideRequestHeaders: z.boolean(), preserveOriginalContent: z.boolean(),
  isPinned: z.boolean(), sortOrder: count, globalWeight: z.number().positive(), maxConcurrency: count.max(100000),
  postRefreshProbeEnabled: z.boolean(), postRefreshProbeModel: z.string(),
  postRefreshProbeScope: probeScope, postRefreshProbeLatencyThresholdMs: count,
};
const endpoint = z.strictObject({ url: siteUrl, enabled: z.boolean(), sortOrder: count });
const siteEdit = z.strictObject({
  ...siteSettings, name: text, url: siteUrl, platform: text,
  customHeaders: z.record(text, z.string()).nullable(), proxyUrl,
  apiEndpoints: z.array(endpoint.partial({ enabled: true, sortOrder: true })).nullable(),
}).partial();
const subscriptionSummary = z.strictObject({
  activeCount: count, totalUsedUsd: z.number(), totalMonthlyLimitUsd: z.number().nullable(),
  totalRemainingUsd: z.number().nullable(), nextExpiresAt: text.nullable(),
  planNames: z.array(text), updatedAt: id.nullable(),
});
const site = z.strictObject({
  ...siteBase, url: siteUrl, ...siteSettings, apiEndpoints: z.array(endpoint.extend({ id })),
  hasProxy: z.boolean(), hasCustomHeaders: z.boolean(), checkinDetection: detection.nullable(),
  connectionModes: z.array(z.enum(['apikey', 'session', 'password'])),
  oauthProvider: text.nullable(), oauthAccountCount: count, accountCount: count,
  totalBalanceUsd: z.number().nullable(), subscriptionSummary: subscriptionSummary.nullable(),
});
const probeTarget = {
  siteScope: z.enum(['ordinary', 'all']), accountId: id.optional(), latencyThresholdMs: count.optional(),
};
// 避免把指定了模型的矛盾请求扩大为一次全量探测。
const probe = z.discriminatedUnion('scope', [
  z.strictObject({ ...probeTarget, scope: z.literal('single'), modelName: text.optional() }),
  z.strictObject({ ...probeTarget, scope: z.literal('all') }),
]);
const model = z.strictObject({
  modelName: text, status: z.enum(['supported', 'unsupported', 'inconclusive', 'skipped']),
  latencyMs: count.nullable(), reason: text.optional(),
});
const probeResult = z.strictObject({ scope: probeScope, probed: count, unsupported: count, details: z.array(model) })
  .refine(({ probed, unsupported, details }) => probed === details.length
    && new Set(details.map(item => item.modelName)).size === probed
    && unsupported === details.filter(item => item.status === 'unsupported' || item.status === 'inconclusive').length);
export const siteProbeEventSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('start'), scope: probeScope, modelsCount: count, modelsToProbe: z.array(text) }),
  model.extend({ type: z.literal('model'), latencyExceeded: z.literal(true).optional() }),
  z.strictObject({ type: z.literal('action'), modelName: text, action: z.literal('disabled') }),
  z.strictObject({ type: z.literal('complete'), result: probeResult }),
  z.strictObject({ type: z.literal('error'), code: text, message: text }),
]);

const account = z.strictObject({
  id, siteId: id, identityRevision: id, status: accountStatus, username: z.string().nullable(),
  displayName: text, note: z.string(), credentialMode, isPinned: z.boolean(), sortOrder: count,
  unitCost: z.number().nullable(), oauthProvider: text.nullable(), checkinEnabled: z.boolean(),
  balanceUsd: z.number().nullable(), balanceUsedUsd: z.number().nullable(), todaySpendUsd: z.number().nullable(),
  hasModelKey: z.boolean().optional(), modelCount: count, lastBalanceRefresh: text.nullable(),
  capabilities: z.strictObject({ canCheckin: z.boolean(), canRefreshBalance: z.boolean(), proxyOnly: z.boolean() }),
  runtimeHealth: z.strictObject({
    state: z.enum(['healthy', 'unhealthy', 'degraded', 'unknown', 'disabled']),
    reason: z.string(), checkedAt: text.nullable(),
  }),
  site: z.strictObject(siteBase), hasProxy: z.boolean(), platformUserId: id.nullable(),
});
const credential = { accessToken: text.regex(/^[^\r\n]+$/), platformUserId: id.optional() };
const verification = { ...credential, siteId: id, credentialMode, proxyUrl };
const refresh = { refreshToken: text.optional(), tokenExpiresAt: id.optional() };
export const accountInitializationSchema = z.discriminatedUnion('status', [
  z.strictObject({ status: z.literal('queued'), taskId: text, reused: z.boolean() }),
  z.strictObject({ status: z.literal('skipped') }),
  z.strictObject({ status: z.literal('completed') }),
  z.strictObject({
    status: z.literal('failed'),
    failedSteps: z.array(z.enum(['schedule', 'tokens', 'balance', 'models', 'routes', 'quota'])).min(1),
  }),
]);
const saved = z.strictObject({
  accountId: id, identityRevision: id, status: accountStatus, initialization: accountInitializationSchema,
});

const oauthProvider = z.strictObject({
  provider: text, label: text, platform: text, enabled: z.boolean(), loginType: z.literal('oauth'),
  requiresProjectId: z.boolean(), supportsDirectAccountRouting: z.boolean(),
  supportsCloudValidation: z.boolean(), supportsNativeProxy: z.boolean(),
});
const oauthProxy = { proxyUrl, useSystemProxy: z.boolean().optional() };
const started = z.strictObject({
  sessionId: oauthSessionIdSchema, provider: text, authorizationUrl: httpUrl,
  instructions: z.strictObject({
    redirectUri: httpUrl, callbackPort: id.max(65535), callbackPath: text, manualCallbackDelayMs: count,
    sshTunnelCommand: text.optional(), sshTunnelKeyCommand: text.optional(),
  }),
});
// OAuth 用量窗口是百分比，不能按金额合计。
const quotaWindow = z.strictObject({
  supported: z.boolean(), used: z.number().nullish(), remaining: z.number().nullish(),
  limit: z.number().nullish(), resetAt: text.nullish(),
});
export const oauthQuotaSchema = z.strictObject({
  status: z.enum(['supported', 'unsupported', 'error']), source: z.enum(['official', 'reverse_engineered']),
  lastSyncAt: text.optional(),
  subscription: z.strictObject({ planType: text.optional(), activeStart: text.optional(), activeUntil: text.optional() }).optional(),
  windows: z.strictObject({ fiveHour: quotaWindow, sevenDay: quotaWindow }), lastLimitResetAt: text.optional(),
});
const connection = z.strictObject({
  accountId: id, identityRevision: id, accountStatus, siteId: id, site: z.strictObject(siteBase),
  provider: text, username: z.string().nullable(), email: text.optional(), accountKey: text.optional(),
  planType: text.optional(), projectId: text.optional(), modelCount: count, modelsPreview: z.array(text),
  quota: oauthQuotaSchema, status: z.enum(['healthy', 'abnormal']), routeChannelCount: count,
  lastModelSyncAt: text.optional(), modelSyncFailed: z.boolean(),
  hasProxy: z.boolean(), useSystemProxy: z.boolean(),
  routeUnit: z.strictObject({
    kind: z.literal('route_unit'), id, name: text,
    strategy: z.enum(['round_robin', 'stick_until_unavailable']), memberCount: count,
  }).nullable(),
});

// 按 operationId 复用参数位置与成功响应。S09 的 event 是逐帧契约，O07 的 204 没有正文。
export const adminAccountSchemas = {
  listSites: { query: empty, response: z.array(site) },
  getSite: { params: idParams, response: site },
  listCheckinPresets: {
    query: empty,
    response: z.array(z.strictObject({
      id: text, label: text, platform: text, automationMode: z.enum(['automatic', 'conditional', 'recognize_only']),
      rewardKind: z.enum(['balance', 'points', 'welfare', 'expiring']),
    })),
  },
  detectSiteCheckin: { params: idParams, response: detection },
  detectSite: {
    body: z.strictObject({ url: siteUrl }),
    response: z.strictObject({ url: siteUrl, platform: text, initializationPresetId: text.optional(), supportsCheckinPresets: z.boolean().optional() }),
  },
  createSite: {
    body: siteEdit.extend({ name: text, url: siteUrl, initializationPresetId: text.optional() }),
    response: z.strictObject({ id, initializationPresetId: text.nullable(), checkinPreset: text }),
  },
  patchSite: {
    params: idParams,
    body: z.union([
      siteEdit.extend({ scope: z.literal('ordinary'), status: status.optional() }).refine((value) => Object.keys(value).length > 1),
      z.strictObject({ scope: z.literal('oauth'), status: z.literal('active') }),
      z.strictObject({ scope: z.literal('oauth'), preserveOriginalContent: z.boolean() }),
    ]),
    response: z.strictObject({ id, status }),
  },
  probeSite: { params: idParams, body: probe, response: probeResult },
  streamSiteProbe: { params: idParams, body: probe, event: siteProbeEventSchema },
  listAccounts: {
    query: z.strictObject({ includeOauth: z.boolean().optional(), refresh: z.boolean().optional() }),
    response: z.strictObject({
      generatedAt: text, accounts: z.array(account),
      sites: z.array(z.strictObject({ ...siteBase, oauthAccountCount: count })),
    }),
  },
  verifyAccount: {
    body: z.strictObject({ ...verification, accountId: id.optional() }),
    response: z.discriminatedUnion('verified', [
      z.strictObject({
        verified: z.literal(true), credentialMode: z.enum(['session', 'apikey']), platformUserId: id.optional(),
        username: text.optional(), balanceUsd: z.number().nullable().optional(),
        modelCount: count.optional(), models: z.array(text).optional(),
      }),
      z.strictObject({
        verified: z.literal(false),
        reason: z.enum(['needs-user-id', 'invalid-user-id', 'invalid-access-token', 'shield-blocked', 'mode-mismatch', 'unverified', 'rate-limited']),
      }),
    ]),
  },
  createAccount: {
    body: z.strictObject({
      ...verification, ...refresh, apiToken: text.optional(), username: text.optional(),
      displayName: z.string().trim().max(120).optional(), note: z.string().max(2000).optional(),
      status: status.optional(), checkinEnabled: z.boolean().optional(), skipModelFetch: z.boolean().optional(),
      isPinned: z.boolean().optional(), sortOrder: count.optional(), unitCost: z.number().nonnegative().nullish(),
      autoCreateModelKey: z.boolean().optional(), creationId: z.uuid().toLowerCase().optional(), limitUsd: z.number().positive().optional(),
    }),
    response: saved,
  },
  replaceAccountSession: {
    params: idParams,
    body: z.strictObject({ ...credential, ...refresh, expectedIdentityRevision: id, status }),
    response: saved,
  },
  listOAuthProviders: {
    query: empty, response: z.strictObject({
      defaults: z.strictObject({ systemProxyConfigured: z.boolean() }), providers: z.array(oauthProvider),
    }),
  },
  startOAuthSession: {
    params: z.strictObject({ provider: text }),
    body: z.strictObject({ ...oauthProxy, projectId: text.optional(), initialStatus: status.optional() }),
    response: started,
  },
  getOAuthSession: { params: sessionParams, response: oauthSessionSnapshotSchema },
  submitOAuthCallback: { params: sessionParams, body: z.strictObject({ callbackUrl: httpUrl }), response: oauthSessionSnapshotSchema },
  listOAuthConnections: {
    query: z.strictObject({
      accountId: id.optional(), siteId: id.optional(), beforeId: id.optional(), limit: id.max(200).optional(), offset: count.optional(),
    }),
    response: z.strictObject({ items: z.array(connection), total: count, limit: id, offset: count }),
  },
  startOAuthRebind: {
    params: accountParams, body: z.strictObject({ ...oauthProxy, expectedIdentityRevision: id }), response: started,
  },
  deleteOAuthConnection: { params: accountParams, body: z.strictObject({ expectedIdentityRevision: id }), response: null },
};
