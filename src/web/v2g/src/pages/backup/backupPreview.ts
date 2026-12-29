import type { api } from '../../../../api';
import { formatInteger } from '../../../../domain/displayFormat';
import { isRecord } from '../../../../valueHelpers';

export const MAX_BACKUP_BYTES = 15 * 1024 * 1024;

export type RestoreBackup = (source:
  | { data: Record<string, unknown> }
  | { webdav: Parameters<typeof api.backup.importWebdav>[0] }
) => Promise<boolean>;

export interface BackupPreview {
  root: Record<string, unknown>;
  /** 导出时间，写法不对时为空。 */
  time: string;
  /** 没有这一部分时为 null。 */
  sites: number | null;
  accounts: number | null;
  settings: number | null;
  /** 跟着站点和连接一起替换的内容，写成“3 条路由”这样的短语。 */
  extras: string[];
  /** 备份里有、但不会导入的部分。 */
  ignored: string[];
}

/** 服务器说明忽略了哪些部分时用的名称。 */
const IGNORED_NAMES: Record<string, string> = {
  'accounts.bookmarks': '书签',
  channelConfigs: '渠道配置',
  tagStore: '标签',
};
export const ignoredName = (section: string) => IGNORED_NAMES[section] ?? section;

const count = (value: unknown) => (Array.isArray(value) ? value.length : null);

/** 账号和设置可能在最外层，也可能在各自的分段里；更早的版本还多包了一层 data。 */
function sectionOf(root: Record<string, unknown>, name: string, matches: (value: Record<string, unknown>) => boolean) {
  const nested = isRecord(root.data) ? root.data[name] : undefined;
  return [root, root[name], nested].filter(isRecord).find(matches);
}

function timeOf(value: unknown): string {
  const time = new Date(typeof value === 'number' || typeof value === 'string' ? value : NaN);
  return Number.isNaN(time.getTime()) ? '' : time.toISOString();
}

/** All API Hub 的账号没有单独的站点列表，独立的 API 凭据也会导入成连接。 */
function previewHub(root: Record<string, unknown>, accounts: Record<string, unknown>) {
  const profiles = isRecord(root.apiCredentialProfiles) ? count(root.apiCredentialProfiles.profiles) : 0;
  return {
    sites: null,
    accounts: (count(accounts.accounts) ?? 0) + (profiles ?? 0),
    settings: null,
    extras: [],
    ignored: [
      ...(count(accounts.bookmarks) ? ['accounts.bookmarks'] : []),
      ...['channelConfigs', 'tagStore'].filter((name) => isRecord(root[name])),
    ].map(ignoredName),
  };
}

/** 核对备份内容。不是 Metapi 或 All API Hub 的备份时抛出原因。 */
export function previewBackup(text: string): BackupPreview {
  let root: unknown;
  try {
    root = JSON.parse(text);
  } catch {
    throw new Error('内容不是有效的 JSON，文件可能不完整或选错了');
  }
  if (isRecord(root) && root.version === 1)
    throw new Error('这是演示环境的数据，不能导入。请选择从 Metapi 导出的备份文件');
  const unknown = new Error('没有识别出备份内容，请选择从 Metapi 导出的备份文件');
  if (!isRecord(root) || root.timestamp == null) throw unknown;
  const time = timeOf(root.timestamp);
  const accounts = sectionOf(root, 'accounts', (value) => Array.isArray(value.sites));
  const settings = sectionOf(root, 'preferences', (value) => Array.isArray(value.settings));
  if (!accounts && isRecord(root.accounts) && Array.isArray(root.accounts.accounts))
    return { root, time, ...previewHub(root, root.accounts) };
  if (!accounts && !settings) throw unknown;
  const extras = [
    [count(accounts?.tokenRoutes), (n: string) => `${n} 条路由`],
    [count(accounts?.accountTokens), (n: string) => `${n} 个令牌`],
    [count(accounts?.downstreamApiKeys), (n: string) => `${n} 把下游密钥`],
  ] as const;
  return {
    root,
    time,
    sites: count(accounts?.sites),
    accounts: count(accounts?.accounts),
    settings: count(settings?.settings),
    extras: extras.flatMap(([amount, label]) => (amount ? [label(formatInteger(amount))] : [])),
    ignored: [],
  };
}

export type BackupScope = 'all' | 'accounts' | 'preferences';

export const BACKUP_SCOPES: { value: BackupScope; label: string }[] = [
  { value: 'all', label: '全部' },
  { value: 'accounts', label: '账号与路由' },
  { value: 'preferences', label: '设置' },
];

export const isBackupScope = (value: string): value is BackupScope =>
  BACKUP_SCOPES.some((scope) => scope.value === value);

/** 账号部分是整体替换，不是合并；设置部分只覆盖备份里有的项。 */
export function overwriteWarning(scope: BackupScope) {
  return scope === 'preferences'
    ? '备份里的设置会覆盖现有的同一项设置，无法撤销。'
    : '现有的站点、连接、令牌、路由和密钥会全部换成备份里的，备份里没有的会删除，无法撤销。建议先导出一份当前配置。';
}
