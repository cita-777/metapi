import type { MessagePage } from '../../../../shared/adminDataContract.js';
import { BATCH_ID_LIMIT } from '../../../../shared/batchWrite.js';
import { checkinLogSecondBoundary, listCheckinLogsQuerySchema } from '../../../../shared/checkinAdminContracts.js';
import type { ManagementAccount, ManagementToken } from '../../../../shared/managementResources';
import { parseProxyLogMetadata } from '../../../../shared/proxyLogMeta.js';
import type { InsightLog } from '../../../api';
import type {
  AnnouncementItem,
  CheckinItem,
  EventItem,
} from '../../../domain/operationsContracts';
import type { DemoClock } from './clock';

const HOUR = 3_600_000;
export const CHECKIN_CRON = '5 0 * * *';
const CHECKIN_OFFSET = 5 * 60_000;
const CHECKIN_DAYS = 21;

/** 第 day 天前的签到结果：成功为主，5 号连接今天失败，7 号每三天要人工验证一次。 */
function checkinResult(accountId: number, day: number): Pick<CheckinItem, 'status' | 'message' | 'reward'> {
  if (accountId === 5 && day % 4 === 0 || accountId === 2 && day % 6 === 5)
    return { status: 'failed', message: '模拟站点返回 HTTP 403：访问凭据没有签到权限，请重新登录后再试', reward: null };
  if (accountId === 7 && day % 3 === 1)
    return { status: 'skipped', message: '人工签到：需要人工验证', reward: null };
  return {
    status: 'success', message: '签到成功',
    reward: accountId === 4 ? '999999.99' : String((2 + ((accountId * 7 + day * 3) % 9)) / 10),
  };
}

/** 从新到旧。 */
export function demoCheckins(accounts: readonly ManagementAccount[], clock: DemoClock): CheckinItem[] {
  const participants = accounts.filter((account) => account.checkinEnabled);
  const runs = clock.daily(CHECKIN_DAYS, CHECKIN_OFFSET);
  const today = clock.dayOf(clock.now);
  // 今天的签到时间还没到时，最近一次是昨天的。
  const firstDay = runs[0] !== undefined && clock.dayOf(runs[0]) === today ? 0 : 1;
  const items = runs.flatMap((time, index) => participants.map((account, position) => {
    const result = checkinResult(account.id, index + firstDay);
    const preset = account.site.platform === 'sub2api';
    return {
      accountId: account.id, accountName: account.username, siteId: account.siteId, siteName: account.site.name,
      identityRevision: account.identityRevision, ...result,
      createdAt: clock.iso(time + position * 2000),
      presetId: preset ? 'sub2api-native-daily' : null, rewardKind: preset ? 'balance' as const : null,
      presetLabel: preset ? 'Sub2API（内置每日签到）' : null, outcomeLabel: result.message ?? '签到成功',
      balanceReward: Number(result.reward ?? 0),
      verificationState: preset ? (result.status === 'success' ? 'verified' as const : 'not_applicable' as const) : null,
      canRetry: result.status !== 'success',
    };
  })).filter((item) => Date.parse(item.createdAt) <= clock.now)
    .sort((left, right) => right.createdAt.localeCompare(left.createdAt));
  return items.map((item, index) => ({ id: items.length - index, ...item }));
}

const NOTICES: readonly {
  accountId: number; hoursAgo: number; level: string; title: string; content: string;
  read?: boolean; endsInHours?: number; dismissed?: boolean;
}[] = [
  { accountId: 1, hoursAgo: 3, level: 'warning', title: '今晚进行线路维护', content: '## 维护安排\n\n今晚 23:00 到次日 01:00 会切换线路，期间请求可能变慢。\n\n- 已有的令牌不受影响\n- 长时间的流式请求请错开这段时间', endsInHours: 20 },
  { accountId: 4, hoursAgo: 16, level: 'info', title: '新增 nebula-chat-4 模型', content: '**nebula-chat-4** 已经可以调用，价格见模型列表。\n\n原来的分组不用修改。' },
  { accountId: 7, hoursAgo: 29, level: 'error', title: '部分区域暂时不可用：AP-East-0123456789-0123456789-0123456789 节点正在恢复', content: '<p>AP-East 节点出现故障，正在恢复。</p><p>请求会自动转到备用节点，<b>耗时可能增加</b>。</p>' },
  { accountId: 2, hoursAgo: 52, level: 'info', title: '签到奖励调整', content: '每日签到的奖励改为 0.2 到 1.0，连续签到不再额外赠送。', read: true },
  { accountId: 5, hoursAgo: 75, level: 'warning', title: '请尽快更新登录凭据', content: '旧的登录凭据即将停用，请重新登录后再签到。', read: true },
  { accountId: 1, hoursAgo: 190, level: 'info', title: '周末活动', content: '周六和周日调用按八折计费。', read: true, endsInHours: -90 },
  { accountId: 7, hoursAgo: 260, level: 'info', title: '文档已更新', content: '接口文档补充了流式响应的说明。\n\n```bash\ncurl https://ap-east-7.invalid/v1/models\n```', read: true },
  { accountId: 2, hoursAgo: 400, level: 'info', title: '欢迎使用', content: '有问题可以在站内留言。', read: true, dismissed: true },
];

export type DemoAnnouncement = AnnouncementItem;

/** 从新到旧。 */
export function demoAnnouncements(accounts: readonly ManagementAccount[], clock: DemoClock): DemoAnnouncement[] {
  const at = (hoursAgo: number) => clock.iso(clock.now - hoursAgo * HOUR);
  return NOTICES.map(({ accountId, hoursAgo, level, title, content, read, endsInHours, dismissed }, index) => {
    const id = NOTICES.length - index;
    const { site } = accounts.find((account) => account.id === accountId)!;
    return {
      id, siteId: site.id, platform: site.platform, level, title, content,
      sourceKey: String(id), startsAt: null, upstreamUpdatedAt: null, lastSeenAt: at(hoursAgo),
      sourceUrl: new URL(`/notice/${id}`, site.url).href,
      upstreamCreatedAt: at(hoursAgo + 1), firstSeenAt: at(hoursAgo),
      readAt: read ? at(hoursAgo - 2) : null,
      endsAt: endsInHours === undefined ? null : clock.iso(clock.now + endsInHours * HOUR),
      dismissedAt: dismissed ? at(hoursAgo - 3) : null,
    };
  });
}

/** 签到汇总、公告和代理失败都对应同一份数据里的记录。从新到旧。 */
export function demoEvents(
  { checkins, announcements, logs, accounts, tokens }: {
    checkins: readonly CheckinItem[];
    announcements: readonly DemoAnnouncement[];
    logs: readonly InsightLog[];
    accounts: readonly ManagementAccount[];
    tokens: readonly ManagementToken[];
  },
  clock: DemoClock,
): EventItem[] {
  const event = (value: Pick<EventItem, 'type' | 'title' | 'message' | 'level' | 'createdAt'> & Partial<EventItem>) =>
    ({ relatedId: null, relatedType: null, ...value });
  const days = new Map<string, CheckinItem[]>();
  for (const item of checkins) {
    const day = clock.dayOf(Date.parse(item.createdAt!));
    days.set(day, [...(days.get(day) ?? []), item]);
  }
  const batches = [...days.values()].map((items) => {
    const count = (status: string) => items.filter((item) => item.status === status).length;
    const failed = count('failed');
    return event({
      type: 'checkin', title: 'checkin summary', relatedType: 'account', level: failed > 0 ? 'warning' : 'info',
      message: `签到批次完成：总计 ${items.length}，成功 ${count('success')}，跳过 ${count('skipped')}，失败 ${failed}`,
      createdAt: items[0].createdAt,
    });
  });
  const notices = announcements.map((item) => event({
    type: 'site_notice', title: `站点公告：${accounts.find((account) => account.siteId === item.siteId)?.site.name ?? item.siteId}`,
    message: `${item.title}\n${item.content}`, level: item.level, relatedId: item.id, relatedType: 'site_announcement', createdAt: item.firstSeenAt,
  }));
  const week = clock.now - 7 * 24 * HOUR;
  const failures = logs
    .filter((row) => row.status === 'failed' && Date.parse(row.createdAt ?? '') >= week)
    .filter((_, index) => index % 6 === 0)
    .map((row) => event({
      type: 'proxy', title: '代理全部失败', message: `模型=${row.modelRequested}, 原因=${parseProxyLogMetadata(row.errorMessage ?? '').messageText}`,
      level: 'error', relatedType: 'route', createdAt: row.createdAt,
    }));
  const synced = [...new Set(tokens.map((token) => token.accountId))].map((accountId, index) => {
    const own = tokens.filter((token) => token.accountId === accountId);
    const masked = own.filter((token) => token.valueStatus !== 'ready').length;
    return event({
      type: 'token', title: '令牌同步成功', level: 'info', relatedId: accountId, relatedType: 'account',
      message: `${own[0].account.username} @ ${own[0].site.name}: 新增 0，更新 ${own.length - masked}，待补全 ${masked}，总数 ${own.length}`,
      createdAt: clock.iso(clock.now - (30 + index * 26) * HOUR),
    });
  });
  const saved = event({
    type: 'status', title: '运行时设置已更新', message: '已更新：自动签到', level: 'info', relatedType: 'settings',
    createdAt: clock.iso(clock.now - 22 * 24 * HOUR),
  });
  const rows = [...batches, ...notices, ...failures, ...synced, saved]
    .sort((left, right) => (right.createdAt ?? '').localeCompare(left.createdAt ?? ''));
  const unreadSince = clock.iso(clock.now - 30 * HOUR);
  return rows.map((row, index) => ({ id: rows.length - index, ...row, read: (row.createdAt ?? '') < unreadSince }));
}

/** 三种记录共用的查询参数，默认值与服务端相同。 */
function readQuery(params: URLSearchParams) {
  const number = (name: string, fallback: number) => {
    const value = Number(params.get(name) ?? fallback);
    return Number.isInteger(value) ? value : fallback;
  };
  const limit = Math.max(1, Math.min(100, number('limit', 30)));
  const offset = Math.max(0, number('offset', 0));
  const q = (params.get('q') ?? '').trim().toLowerCase();
  const choice = (name: string) => {
    const value = params.get(name);
    return value === 'all' ? null : value;
  };
  const from = Date.parse(params.get('from') ?? '');
  const to = Date.parse(params.get('to') ?? '');
  return {
    limit, offset, choice,
    page: <T,>(rows: readonly T[]) => rows.slice(offset, offset + limit),
    matches: (...texts: (string | null)[]) => !q || texts.some((text) => text?.toLowerCase().includes(q)),
    sameId: (name: string, id: number | null) => !params.get(name) || id === Number(params.get(name)),
    inTime: (createdAt: string | null) => {
      const time = Date.parse(createdAt ?? '');
      return !(time < from) && !(time >= to);
    },
  };
}

export function listCheckins(records: readonly CheckinItem[], params: URLSearchParams) {
  if (new Set(params.keys()).size !== params.size) return null;
  const parsed = listCheckinLogsQuerySchema.safeParse(Object.fromEntries(params));
  if (!parsed.success) return null;
  const { includeDetached, from, to } = parsed.data;
  const filters = new URLSearchParams(params);
  if (from) filters.set('from', checkinLogSecondBoundary(from)!);
  if (to) filters.set('to', checkinLogSecondBoundary(to)!);
  const query = readQuery(filters);
  const status = query.choice('status');
  const inWindow = records.filter((item) =>
    (includeDetached || item.accountId != null) &&
    query.sameId('accountId', item.accountId) && query.sameId('siteId', item.siteId) && query.inTime(item.createdAt) &&
    query.matches(item.accountName, item.siteName, item.message, item.reward));
  const rows = inWindow.filter((item) => !status || item.status === status);
  const count = (value: string) => rows.filter((item) => item.status === value).length;
  // 每个连接看最近一次，与结果筛选无关。
  const latest = new Map<number, CheckinItem>();
  for (const item of inWindow) if (item.accountId != null && !latest.has(item.accountId)) latest.set(item.accountId, item);
  const failures = [...latest.values()].flatMap(({ id: logId, accountId, identityRevision, status, canRetry }) =>
    status === 'failed' && canRetry && accountId != null && identityRevision != null ? [{ logId, accountId, identityRevision }] : [])
    .sort((left, right) => left.accountId - right.accountId);
  return {
    items: query.page(rows), total: rows.length, limit: query.limit, offset: query.offset,
    summary: { success: count('success'), failed: count('failed'), skipped: count('skipped') },
    retryTargets: failures.slice(0, BATCH_ID_LIMIT),
    retryLimitReached: failures.length > BATCH_ID_LIMIT,
  };
}

export const countUnread = (events: readonly EventItem[]) => events.filter((event) => !event.read).length;

export function listEvents(records: readonly EventItem[], params: URLSearchParams): MessagePage<EventItem> {
  const query = readQuery(params);
  const [type, level, read] = [query.choice('type'), query.choice('level'), query.choice('read')];
  const rows = records.filter((event) =>
    (!type || event.type === type) && (!level || event.level === level) && (!read || String(event.read) === read) &&
    query.inTime(event.createdAt) && query.matches(event.title, event.message));
  return { items: query.page(rows), total: rows.length, globalUnread: countUnread(records), limit: query.limit, offset: query.offset };
}

export function listAnnouncements(
  records: readonly DemoAnnouncement[],
  params: URLSearchParams,
  now: number,
): MessagePage<AnnouncementItem> {
  const query = readQuery(params);
  const [status, read] = [query.choice('status'), query.choice('read')];
  const stateOf = (item: DemoAnnouncement) => {
    if (item.dismissedAt) return 'dismissed';
    return item.endsAt && Date.parse(item.endsAt) < now ? 'expired' : 'active';
  };
  const rows = records.filter((item) =>
    query.sameId('siteId', item.siteId) && (!read || String(item.readAt !== null) === read) &&
    (!status || stateOf(item) === status) && query.inTime(item.firstSeenAt) &&
    (!query.choice('platform') || query.choice('platform') === item.platform) && query.matches(item.title, item.content));
  return {
    items: query.page(rows), total: rows.length, globalUnread: records.filter((item) => !item.readAt).length,
    limit: query.limit, offset: query.offset,
  };
}
