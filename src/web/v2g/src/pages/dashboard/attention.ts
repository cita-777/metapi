import type { InsightLog, ManagedRoute } from '../../../../api';
import { parseServerUtcDateTime } from '../../../../domain/displayFormat';
import { matchesTokenRouteModelPattern } from '../../../../../shared/tokenRoutePatterns.js';
import { connectionLamp } from '../management/connectionState';
import { shareOf } from '../management/keyState';
import type { ManagementAccount, ManagementDownstreamKey } from '../management/resourceQueries';
import { hadNoChannel } from '../proxy-logs/logPresentation';
import type { DashboardChannelScope } from './dashboardPresentation';

export const DAY = 86_400_000;
/** 密钥还剩多久到期时开始提醒。 */
const SOON = 3 * DAY;
/** 额度用掉几成时开始提醒。 */
const NEARLY = 0.9;
/** 连接看着正常，但最近至少失败这么多次、占到这么多，也要看一眼。 */
const OFTEN = { times: 4, share: 0.3 };
/** 打错一次模型名不算。 */
const STRANDED = 2;

type Of<Kind extends string, More> = { id: string; kind: Kind; lamp: 'error' | 'warn' } & More;
export type KeyLimit = 'expiry' | 'cost' | 'requests';

/** 需要处理的一件事。说的是哪个东西出了问题，不是哪一次失败：修好它或者停用它，就不再出现。 */
export type Attention =
  | Of<'connection', { account: ManagementAccount; recent: Tally }>
  | Of<'key', { key: ManagementDownstreamKey; limit: KeyLimit }>
  | Of<'model', { model: string; failed: number; lastAt: string | null; route: ManagedRoute | null }>;

interface Tally {
  calls: number;
  failed: number;
}

/** 有请求却没有选到通道的模型。 */
export type Stranded = ReadonlyMap<string, { failed: number; lastAt: string | null }>;

/** 从失败记录里找出没有选到通道的模型，记录从新到旧。 */
export function strandedModels(logs: readonly InsightLog[]): Stranded {
  const stranded = new Map<string, { failed: number; lastAt: string | null }>();
  for (const log of logs) {
    if (!hadNoChannel(log) || !log.modelRequested) continue;
    const known = stranded.get(log.modelRequested);
    stranded.set(log.modelRequested, { failed: (known?.failed ?? 0) + 1, lastAt: known?.lastAt ?? log.createdAt });
  }
  return stranded;
}

/** 这个连接最近用得怎么样。检测通过之前的失败不再算，客户端自己断开的也不算。 */
function tallyOf({ id, runtimeHealth: { state, checkedAt } }: ManagementAccount, recent: readonly InsightLog[]): Tally {
  const since = state === 'healthy' ? parseServerUtcDateTime(checkedAt)?.getTime() ?? 0 : 0;
  const rows = recent.filter((log) => log.accountId === id && log.terminationReason !== 'client_abort' &&
    (parseServerUtcDateTime(log.createdAt)?.getTime() ?? 0) > since);
  return { calls: rows.length, failed: rows.filter(({ status }) => status !== 'success').length };
}

function keyTrouble(key: ManagementDownstreamKey, now: number): { limit: KeyLimit; lamp: 'error' | 'warn' } | null {
  const left = (parseServerUtcDateTime(key.expiresAt)?.getTime() ?? Infinity) - now;
  const cost = shareOf(key.usedCost, key.maxCost) ?? 0;
  const requests = shareOf(key.usedRequests, key.maxRequests) ?? 0;
  if (left <= 0) return { limit: 'expiry', lamp: 'error' };
  if (cost >= 1) return { limit: 'cost', lamp: 'error' };
  if (requests >= 1) return { limit: 'requests', lamp: 'error' };
  if (left <= SOON) return { limit: 'expiry', lamp: 'warn' };
  if (cost >= NEARLY) return { limit: 'cost', lamp: 'warn' };
  return requests >= NEARLY ? { limit: 'requests', lamp: 'warn' } : null;
}

const answersTo = (route: ManagedRoute, model: string) =>
  route.displayName?.trim() === model || matchesTokenRouteModelPattern(model, route.modelPattern);

/** 合并路由也带有来源通道。开关刚拨过时，页面上的连接比路由快照更新。 */
function canServe(route: ManagedRoute, accounts: ReadonlyMap<number, ManagementAccount>): boolean {
  return route.enabled !== false && route.channels.some((channel) => {
    if (!channel.enabled || channel.site?.status === 'disabled' || channel.token?.enabled === false) return false;
    const current = accounts.get(channel.accountId);
    const status = current?.status ?? channel.account?.status;
    // 路由池能换成员，不能只看通道上登记的那一个账号。
    if (channel.oauthRouteUnitId && channel.routeUnit) {
      return channel.routeUnit.members.some(({ accountId }) => {
        const member = accounts.get(accountId);
        return member ? member.status === 'active' && member.site.status !== 'disabled'
          : accountId === channel.accountId && status === 'active';
      });
    }
    if (status === 'disabled' || current?.site.status === 'disabled') return false;
    // 指定令牌的通道不依赖账号会话，缺少指定的令牌时也不能退回账号凭据。
    if (channel.tokenId != null) return channel.token?.id === channel.tokenId;
    return status === 'active' || !!channel.oauthRouteUnitId;
  });
}

export function collectAttention(
  { scope, accounts, placedAccounts = accounts, recent, keys, stranded, routes }: {
    scope: DashboardChannelScope;
    accounts: readonly ManagementAccount[];
    /** 刚停用的连接在列表里暂时留在原处，核对通道时仍用最新状态。 */
    placedAccounts?: readonly ManagementAccount[];
    /** 总机上画着的那些调用。 */
    recent: readonly InsightLog[];
    keys: readonly ManagementDownstreamKey[];
    stranded: Stranded;
    routes: readonly ManagedRoute[];
  },
  now = Date.now(),
): Attention[] {
  const items: Attention[] = [];
  const inScope = placedAccounts.filter((account) => scope === 'all' || (scope === 'oauth') === Boolean(account.oauthProvider));
  for (const account of [...inScope].sort((left, right) => left.id - right.id)) {
    const lamp = connectionLamp(account);
    if (lamp === 'off') continue;
    const tally = tallyOf(account, recent);
    const oftenFails = lamp === 'on' && tally.failed >= OFTEN.times && tally.failed >= tally.calls * OFTEN.share;
    if (lamp === 'error' || account.hasModelKey === false || oftenFails) {
      items.push({ id: `connection:${account.id}`, kind: 'connection', lamp: lamp === 'error' ? 'error' : 'warn', account, recent: tally });
    }
  }
  // 密钥和模型不分接入方式，只在看全部渠道时列出。
  if (scope === 'all') {
    for (const key of [...keys].sort((left, right) => left.id - right.id)) {
      const trouble = key.enabled ? keyTrouble(key, now) : null;
      if (trouble) items.push({ id: `key:${key.id}`, kind: 'key', key, ...trouble });
    }
    const byId = new Map(accounts.map((account) => [account.id, account]));
    for (const [model, { failed, lastAt }] of stranded) {
      if (failed < STRANDED) continue;
      const matching = routes.filter((route) => answersTo(route, model));
      if (matching.some((route) => canServe(route, byId))) continue;
      items.push({ id: `model:${model}`, kind: 'model', lamp: 'error', model, failed, lastAt, route: matching[0] ?? null });
    }
  }
  return [...items.filter(({ lamp }) => lamp === 'error'), ...items.filter(({ lamp }) => lamp === 'warn')];
}

/** 提高到多少：原来的 1.5 倍和 2 倍，取两位有效数字，一定比已经用掉的多。 */
export function higherLimits(limit: number, used: number, kind: Exclude<KeyLimit, 'expiry'> = 'cost'): number[] {
  const base = Math.max(limit, used) || 10;
  const values = [1.5, 2].map((times) => {
    const unit = 10 ** (Math.floor(Math.log10(base * times)) - 1);
    return Number((Math.ceil((base * times) / unit - 1e-9) * unit).toPrecision(2));
  });
  return kind === 'requests' ? [...new Set(values.map(Math.ceil))] : values;
}
