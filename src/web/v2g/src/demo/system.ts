import type { z } from 'zod';
import type { ManagementSite } from '../../../../shared/managementResources';
import { parseProxyLogMetadata } from '../../../../shared/proxyLogMeta.js';
import type { InsightLog, ProxyDebugTraceDetail, ProxyDebugTraceListItem, SiteCheckinPreset, UpdateCenterStatus } from '../../../api';
import type { RuntimeSettingsView, webdavSchema } from '../../../domain/operationsContracts';
import { CHECKIN_CRON } from './activity';
import type { DemoClock } from './clock';
import { settings } from './fixtures/settings';

export function demoSettings(clock: DemoClock): RuntimeSettingsView {
  return { ...settings, checkinEnabled: true, checkinScheduleMode: 'cron', checkinCron: CHECKIN_CRON, serverTimeZone: clock.timezone };
}

export const checkinPresets: SiteCheckinPreset[] = [
  { id: 'sub2api-native-daily', label: 'Sub2API（内置每日签到）', platform: 'sub2api', automationMode: 'automatic', rewardKind: 'balance' },
  { id: 'sub2api-demo-points', label: '示例预设（积分签到）', platform: 'sub2api', automationMode: 'recognize_only', rewardKind: 'points' },
];

// 没有保存登录时页面显示填写入口，不会去加载外部监控站。
export const monitorConfig = { ldohCookieConfigured: false, ldohCookieMasked: '' };

export const databaseState = {
  success: true,
  active: { dialect: 'sqlite', connection: '/app/data/hub.db', ssl: false },
  saved: null,
  restartRequired: false,
};

export function webdavState(clock: DemoClock): z.infer<typeof webdavSchema> {
  return {
    success: true,
    config: {
      enabled: true, fileUrl: 'https://dav.example.invalid/metapi-demo.json', username: 'demo', hasPassword: true,
      passwordMasked: '****', exportType: 'all', autoSyncEnabled: true, autoSyncCron: '0 3 * * *',
    },
    state: { lastSyncAt: clock.iso(clock.daily(2, 3 * 3_600_000)[0]), lastError: null },
  };
}

const VERSION = '2.0.0';
export const health = { status: 'ok', ready: true, version: VERSION };

export function updateCenterStatus(clock: DemoClock): UpdateCenterStatus {
  return {
    supported: true, mode: 'docker', reason: null, currentVersion: VERSION, currentChannel: 'stable',
    updateAction: null, updateBlockedReason: null,
    latestRelease: {
      channel: 'stable', prerelease: false, source: 'github-release', rawVersion: VERSION, normalizedVersion: VERSION,
      tagName: `v${VERSION}`, displayVersion: VERSION, url: `https://releases.example.invalid/v${VERSION}`,
      publishedAt: clock.iso(clock.now - 6 * 86_400_000), assets: [],
    },
    installedVersions: [
      { version: VERSION, current: true, previous: false, switchBlockedReason: null },
      { version: '1.9.0', current: false, previous: true, switchBlockedReason: null },
    ],
    updateState: 'healthy', restartPending: false, canUpdate: false, canRollback: true, lastError: null,
    config: { enabled: true, channel: 'stable', autoCheck: true },
    runningTask: null, lastFinishedTask: null, runtime: null,
  };
}

const CLIENT_LABELS: Readonly<Record<string, string>> = { codex: 'Codex', claude_code: 'Claude Code' };
const CLIENT_FAMILIES = ['codex', 'claude_code', null];
export const clientFamilyOf = (round: number) => CLIENT_FAMILIES[round % CLIENT_FAMILIES.length];
export const clientOptions = Object.entries(CLIENT_LABELS)
  .map(([family, label]) => ({ value: `family:${family}`, label: `协议 · ${label}` }));

const PATH = '/v1/chat/completions';
const json = (value: unknown) => JSON.stringify(value);

/** 最近的一次失败和两次成功。 */
export function demoTraces(logs: readonly InsightLog[], sites: readonly ManagementSite[]): ProxyDebugTraceDetail[] {
  const recent = [
    ...logs.filter((row) => row.status === 'success').slice(0, 2),
    ...logs.filter((row) => row.status === 'failed' && row.siteId !== null).slice(0, 1),
  ].sort((left, right) => right.id - left.id);
  return recent.map((row, index) => {
    const failed = row.status === 'failed';
    const reason = failed ? parseProxyLogMetadata(row.errorMessage ?? '').messageText : null;
    const headers = json({ authorization: '[已隐藏]', 'content-type': 'application/json' });
    const body = json({ model: row.modelRequested, stream: row.isStream, messages: [{ role: 'user', content: '你好' }] });
    const response = json(failed
      ? { error: { message: reason } }
      : { model: row.modelActual, usage: { prompt_tokens: row.promptTokens, completion_tokens: row.completionTokens } });
    const site = sites.find((item) => item.id === row.siteId)!;
    return {
      trace: {
        id: recent.length - index, createdAt: row.createdAt, updatedAt: row.createdAt, downstreamPath: PATH,
        clientKind: row.clientFamily, sessionId: `demo-session-${row.id}`, requestedModel: row.modelRequested,
        selectedChannelId: row.channelId, selectedRouteId: row.routeId, selectedAccountId: row.accountId,
        selectedSiteId: row.siteId, selectedSitePlatform: row.platform,
        requestHeadersJson: headers, requestBodyJson: body,
        finalStatus: row.status, finalHttpStatus: row.httpStatus, finalUpstreamPath: PATH, finalResponseBodyJson: response,
      },
      attempts: [{
        id: recent.length - index, attemptIndex: 0, endpoint: 'chat', requestPath: PATH, targetUrl: new URL(PATH, site.url).href,
        requestHeadersJson: headers, requestBodyJson: body, responseStatus: row.httpStatus, responseBodyJson: response,
        rawErrorText: reason, createdAt: row.createdAt,
      }],
    };
  });
}

export function listTraces(traces: readonly ProxyDebugTraceDetail[], params: URLSearchParams): { items: ProxyDebugTraceListItem[] } {
  const limit = Math.max(1, Math.trunc(Number(params.get('limit') ?? 50)) || 50);
  return {
    items: traces.slice(0, limit).map(({ trace }) => ({
      id: trace.id, createdAt: trace.createdAt ?? '', downstreamPath: trace.downstreamPath ?? '', clientKind: trace.clientKind,
      sessionId: trace.sessionId, requestedModel: trace.requestedModel, selectedChannelId: trace.selectedChannelId,
      finalStatus: trace.finalStatus, finalHttpStatus: trace.finalHttpStatus, finalUpstreamPath: trace.finalUpstreamPath,
    })),
  };
}
