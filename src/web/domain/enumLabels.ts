import type { EnumTranslationContext } from './enumTranslations';

export type EnumTone = 'success' | 'warning' | 'destructive' | 'secondary';
export type EnumLabel = { label: string; translate: boolean; tone: EnumTone; context?: EnumTranslationContext };

// 这里只描述显示语义；请求参数、过滤值和后端原始记录保持原值。
export const enumLabels = {
  requestStatus: { success: '成功', retried: '重试', failed: '失败', skipped: '跳过', unknown: '未知' },
  accessType: { account: '账号接入', oauth: 'OAuth 接入', unknown: '未知归属' },
  accessScope: { all: '全部渠道', account: '账号接入', oauth: 'OAuth 接入' },
  terminationReason: { completed: '已完成', upstream_error: '上游错误', client_abort: '客户端断开', timeout: '请求超时', unknown: '未知' },
  usageSource: { upstream: '上游用量', 'self-log': '站点日志', unknown: '未知' },
  eventLevel: { info: '信息', warning: '警告', error: '错误' },
  eventType: { checkin: '签到', balance: '余额', proxy: '代理请求', status: '状态', token: '令牌', maintenance: '维护', site_notice: '站点公告', 'site-announcements-sync': '公告同步' },
  jobStatus: { pending: '待处理', running: '运行中', succeeded: '已完成', failed: '失败', cancelled: '已取消' },
  updateState: { idle: '待命', checking: '正在检查更新', downloading: '正在下载更新', staging: '正在准备新版本', switching: '正在切换版本', restarting: '正在重启', healthy: '运行正常', failed: '更新任务失败', rolled_back: '已回滚版本', unsupported: '不支持应用内更新' },
  verificationState: { verified: '已验证', unverified: '未验证', not_applicable: '不适用' },
  databaseDialect: { sqlite: 'SQLite', mysql: 'MySQL', postgres: 'PostgreSQL' },
  backupType: { all: '全部配置', accounts: '账号与路由', preferences: '设置偏好' },
  credentialMode: { auto: '自动识别', apikey: 'API Key', session: '账号接入', oauth: 'OAuth 接入' },
} as const;

export type EnumKind = keyof typeof enumLabels;
const translationContexts: Partial<Record<EnumKind, EnumTranslationContext>> = {
  accessType: 'accessType',
  accessScope: 'accessScope',
};
const tones: Partial<Record<EnumKind, Readonly<Record<string, EnumTone>>>> = {
  requestStatus: { success: 'success', retried: 'warning', failed: 'destructive' },
  eventLevel: { warning: 'warning', error: 'destructive' },
};

export function resolveEnumLabel(kind: EnumKind, value: string | null | undefined): EnumLabel {
  if (value == null || value === '') return { label: '未知', translate: true, tone: 'secondary' };
  const labels: Readonly<Record<string, string>> = enumLabels[kind];
  const known = Object.hasOwn(labels, value);
  const toneMap = tones[kind];
  return {
    label: known ? labels[value] : value,
    translate: known,
    tone: toneMap && Object.hasOwn(toneMap, value) ? toneMap[value] : 'secondary',
    ...(known && translationContexts[kind] ? { context: translationContexts[kind] } : {}),
  };
}

export function resolveLogStatusLabel(status: string | null | undefined, terminationReason?: string | null): EnumLabel {
  return terminationReason === 'client_abort'
    ? resolveEnumLabel('terminationReason', terminationReason)
    : resolveEnumLabel('requestStatus', status);
}

export function enumOptions(kind: EnumKind, values: readonly string[]) {
  return values.map((value) => ({ value, ...resolveEnumLabel(kind, value) }));
}

// 连接投影只携带 key；授权编辑器已有的 provider metadata 优先于此显示兜底。
const providerNames: Readonly<Record<string, string>> = {
  codex: 'Codex', claude: 'Claude', 'gemini-cli': 'Gemini CLI', antigravity: 'Antigravity',
};

export function resolveProviderLabel(
  value: string | null | undefined,
  metadata: readonly { provider: string; label: string }[] = [],
): EnumLabel {
  if (!value) return { label: '未知', translate: true, tone: 'secondary' };
  const label = metadata.find((entry) => entry.provider === value)?.label
    || (Object.hasOwn(providerNames, value) ? providerNames[value] : value);
  return { label, translate: false, tone: 'secondary' };
}

export function enumLabelText(value: EnumLabel, translate: (source: string, context?: EnumTranslationContext) => string): string {
  return value.translate ? translate(value.label, value.context) : value.label;
}
