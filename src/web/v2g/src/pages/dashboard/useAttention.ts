import { resetUsage } from '../management/keyActions';
import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import type { ApiRequestOptions, DashboardInsightResponse, InsightLog } from '../../../../api';
import { invalidateDomains, useDomainResource, type DomainId } from '@/app/domainResources';
import type { Failure } from '@/components/shared/RowFailure';
import { useSwitches } from '@/components/shared/useSwitches';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { connectionLamp } from '../management/connectionState';
import { keySwitch } from '../management/keyState';
import {
  api, checkConnection, commandFailures, commandResult,
  type ManagementAccount, type ManagementDownstreamKey, type useDownstreamKeys,
} from '../management/resourceQueries';
import type { ConnectionSwitches } from '../management/useConnectionSwitches';
import { collectAttention, DAY, strandedModels, type Attention, type Stranded } from './attention';
import type { DashboardChannelScope } from './dashboardPresentation';
import type { useRecentCalls } from './useRecentCalls';

const NO_KEYS: ManagementDownstreamKey[] = [];
const NO_CALLS: readonly InsightLog[] = [];
const NONE_STRANDED: Stranded = new Map();

interface Fix {
  busy?: boolean;
  /** 写完时的概况。等下一次读取结束，才能再次操作。 */
  until?: DashboardInsightResponse;
  failure?: Failure;
}

/** 当场处理的进度。几件事可以同时做，没做成的原因写在各自那一行。 */
function useFixes(read: DashboardInsightResponse | undefined, dashboardError: Error | null, checksSettled: boolean) {
  const [fixes, setFixes] = useState<ReadonlyMap<string, Fix>>(new Map());
  const live = useRef({ read, running: new Set<string>() });
  useLayoutEffect(() => {
    live.current.read = read;
    if (!checksSettled) return;
    // 每项修复都会刷新概况。失败时保留的是旧数据，错误也表示这次读取已经结束。
    setFixes((all) => {
      const waiting = [...all].filter(([, { until }]) => !until || (until === read && !dashboardError));
      return waiting.length === all.size ? all : new Map(waiting);
    });
  }, [read, dashboardError, checksSettled]);
  const fix = useCallback(
    async (id: string, what: string, work: (options: ApiRequestOptions) => Promise<unknown>, domains: readonly DomainId[]) => {
      const { current } = live;
      if (current.running.has(id)) return;
      current.running.add(id);
      const session = getAuthSession();
      const mark = (next: Fix) => setFixes((all) => new Map(all).set(id, next));
      mark({ busy: true });
      try {
        const record = commandResult(await work({ signal: session.signal }));
        invalidateDomains(domains, session);
        const [trouble] = commandFailures(record);
        if (trouble) throw new Error(trouble.error);
        mark({ until: current.read });
      } catch (error) {
        if (!isCurrentAuthSession(session)) return;
        const retry = () => void fix(id, what, work, domains);
        mark({ failure: { what, error: error instanceof Error ? error : '操作失败', retry } });
      } finally {
        current.running.delete(id);
      }
    },
    [],
  );
  return {
    fix,
    busy: (id: string) => {
      const it = fixes.get(id);
      return it?.busy === true || it?.until !== undefined;
    },
    failure: (id: string) => fixes.get(id)?.failure,
  };
}

/** 仪表盘上需要处理的事，和当场处理它们的办法。`view` 换了以后，刚停用的才从列表里拿掉。 */
export function useAttention({ scope, shownScope, view, enabled, accounts, recent, dashboardRead, dashboardError, power, keys }: {
  scope: DashboardChannelScope;
  /** 换渠道时，新的读到之前还显示着哪一个。 */
  shownScope: DashboardChannelScope;
  view: string;
  /** 一次都没有调用过时没有事要处理。 */
  enabled: boolean;
  /** 套上开关结果的连接。 */
  accounts: readonly ManagementAccount[];
  recent: ReturnType<typeof useRecentCalls>;
  /** 随概况一起读回，拨动连接开关不会改变它。 */
  dashboardRead: DashboardInsightResponse | undefined;
  dashboardError: Error | null;
  power: ConnectionSwitches;
  keys: ReturnType<typeof useDownstreamKeys>;
}) {
  // 只在全部渠道下核对密钥和无通道记录，和概况一起读取。
  const checkAll = shownScope === 'all';
  const failures = useDomainResource(
    ['usage'],
    async (signal) => {
      const { items } = await api.getInsightLogs(
        { status: 'failed', from: new Date(Date.now() - DAY).toISOString(), limit: 100, offset: 0 },
        { signal },
      );
      return strandedModels(items);
    },
    { enabled: checkAll, pollIntervalMs: 60_000 },
  );
  const stranded = failures.data ?? NONE_STRANDED;
  // 有没有路由接得住，只在有模型没选到通道时才查。
  const strays = checkAll && stranded.size > 0;
  const routes = useDomainResource(['routes', 'tokens', 'sites', 'oauth'], (signal) => api.routes.list({ signal }), { enabled: strays });
  const checks = [recent, ...(checkAll ? [keys, failures] : []), ...(strays ? [routes] : [])];
  const failedChecks = checks.filter(({ error }) => error !== null);
  const current = enabled && scope === shownScope;
  // 后台刷新一开始就会清空错误。可以沿用上次成功的结论，失败后要等新结果。
  const [wasReady, setWasReady] = useState(false);
  const ready = current && checks.every(({ status, refreshing }) => status === 'ready' && (!refreshing || wasReady));
  if (wasReady !== ready) setWasReady(ready);

  const keyRows = keys.data ?? NO_KEYS;
  const keyPower = useSwitches({ ...keySwitch, rows: keyRows, view });

  const checksSettled = checks.every(({ status, refreshing }) => !refreshing && (status === 'ready' || status === 'error'));
  const fixes = useFixes(dashboardRead, dashboardError, checksSettled);

  const seen = <T,>(rows: readonly T[], on: (row: T) => boolean, placed: (row: T) => T) =>
    rows.map((row) => (on(row) ? row : placed(row)));
  const isOn = ({ status }: ManagementAccount) => status !== 'disabled';
  const items = enabled
    ? collectAttention({
      scope: shownScope,
      recent: recent.data?.logs ?? NO_CALLS,
      accounts,
      placedAccounts: seen(accounts, isOn, power.placed),
      keys: seen(keyPower.rows, keySwitch.isOn, keyPower.placed),
      stranded,
      // 还没读到路由时不能说没有路由。
      routes: routes.data ?? [],
    }).filter((item) => item.kind !== 'model' || routes.data !== null)
    : [];

  /** 现在的样子。列表里的可能是停用之前的。 */
  const liveAccount = (item: Attention) => (item.kind === 'connection' ? accounts.find(({ id }) => id === item.account.id) : undefined);
  const liveKey = (item: Attention) => (item.kind === 'key' ? keyPower.rows.find(({ id }) => id === item.key.id) : undefined);
  const isOff = (item: Attention) => {
    const account = liveAccount(item);
    if (account) return !isOn(account);
    const key = liveKey(item);
    return key ? !key.enabled : false;
  };
  const waiting = items.filter((item) => !isOff(item));
  return {
    items,
    /** 还有几件要处理。刚在这里停用的留在原处，但不再算。 */
    waiting: waiting.length,
    worst: waiting.some(({ lamp }) => lamp === 'error') ? ('error' as const) : waiting.length > 0 ? ('warn' as const) : null,
    /** 已经查到的先列出来，不用等失败记录。 */
    known: enabled && (!checkAll || keys.data !== null || keys.error !== null),
    /** 该查的都查到了，才能说没有事要处理。 */
    ready,
    checkError: current ? failedChecks[0]?.error ?? null : null,
    retryChecks: () => {
      for (const check of failedChecks) void check.reload();
    },
    isOff,
    /** 从列表里消失的是修好了，不是在别处停用或删除了。 */
    isSolved: (item: Attention) => {
      if (item.kind === 'model') return true;
      const account = liveAccount(item);
      return account ? connectionLamp(account) !== 'off' : liveKey(item)?.enabled === true;
    },
    busy: (item: Attention) => fixes.busy(item.id) || (item.kind === 'connection' && power.models.isReading(item.account)),
    failure: (item: Attention): Failure | undefined =>
      item.kind === 'connection'
        ? power.failure(item.account) ?? fixes.failure(item.id)
        : item.kind === 'key'
          ? keyPower.failure(item.key) ?? fixes.failure(item.id)
          : undefined,
    switchOf: (item: Attention) =>
      item.kind === 'connection'
        ? power.propsOf(liveAccount(item) ?? item.account)
        : item.kind === 'key'
          ? keyPower.propsOf(liveKey(item) ?? item.key)
          : null,
    check: (account: ManagementAccount) =>
      void fixes.fix(`connection:${account.id}`, '没有检测完', (options) => checkConnection(account, options), ['accounts', 'oauth', 'models', 'routes']),
    editKey: (key: ManagementDownstreamKey, what: string, changes: Parameters<typeof api.downstreamKeys.edit>[1]) =>
      void fixes.fix(`key:${key.id}`, what, (options) => api.downstreamKeys.edit(key.id, changes, options), keySwitch.domains),
    resetKey: (key: ManagementDownstreamKey) =>
      void fixes.fix(`key:${key.id}`, '没有重置', (options) => resetUsage(key.id, options), keySwitch.domains),
  };
}

export type AttentionQueue = ReturnType<typeof useAttention>;
