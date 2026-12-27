import { useCallback, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { ApiRequestOptions, InsightLog } from '../../../../api';
import { invalidateDomains, useDomainResource, type DomainId } from '@/app/domainResources';
import type { Failure } from '@/components/shared/RowFailure';
import { useSwitches } from '@/components/shared/useSwitches';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { connectionLamp } from '../management/connectionState';
import { keySwitch } from '../management/keyState';
import { api, checkConnection, commandResult, type ManagementAccount, type ManagementDownstreamKey } from '../management/resourceQueries';
import type { ConnectionSwitches } from '../management/useConnectionSwitches';
import { collectAttention, DAY, strandedModels, type Attention, type Stranded } from './attention';
import type { DashboardChannelScope } from './dashboardPresentation';

const NO_KEYS: ManagementDownstreamKey[] = [];
const NO_CALLS: readonly InsightLog[] = [];
const NONE_STRANDED: Stranded = new Map();

interface Fix {
  busy?: boolean;
  /** 做完时手里的那份数据。换了新的一份，才知道修好没有。 */
  until?: unknown;
  failure?: Failure;
}

/** 当场处理的进度。几件事可以同时做，没做成的原因写在各自那一行。 */
function useFixes(read: unknown) {
  const [fixes, setFixes] = useState<ReadonlyMap<string, Fix>>(new Map());
  const live = useRef({ read, running: new Set<string>() });
  useLayoutEffect(() => {
    live.current.read = read;
  });
  const fix = useCallback(
    async (id: string, what: string, work: (options: ApiRequestOptions) => Promise<unknown>, domains: readonly DomainId[]) => {
      const { current } = live;
      if (current.running.has(id)) return;
      current.running.add(id);
      const session = getAuthSession();
      const mark = (next: Fix) => setFixes((all) => new Map(all).set(id, next));
      mark({ busy: true });
      try {
        commandResult(await work({ signal: session.signal }));
        mark({ until: current.read });
        invalidateDomains(domains, session);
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
      return it !== undefined && (it.busy === true || (it.until !== undefined && it.until === read));
    },
    failure: (id: string) => fixes.get(id)?.failure,
  };
}

/** 仪表盘上需要处理的事，和当场处理它们的办法。`view` 换了以后，刚停用的才从列表里拿掉。 */
export function useAttention({ scope, shownScope, view, enabled, accounts, recent, loadedAt, power, keys }: {
  scope: DashboardChannelScope;
  /** 换渠道时，新的读到之前还显示着哪一个。 */
  shownScope: DashboardChannelScope;
  view: string;
  /** 一次都没有调用过时没有事要处理。 */
  enabled: boolean;
  /** 套上开关结果的连接。 */
  accounts: readonly ManagementAccount[];
  /** 最近的调用。还没读到时为 undefined，没有读到时为 null。 */
  recent: readonly InsightLog[] | null | undefined;
  /** 连接是什么时候读到的。 */
  loadedAt: number | undefined;
  power: ConnectionSwitches;
  /** 下游密钥。还没读到时为 undefined，没有读到时为 null。 */
  keys: ManagementDownstreamKey[] | null | undefined;
}) {
  const failures = useDomainResource(
    ['usage'],
    async (signal) => {
      const { items } = await api.getInsightLogs(
        {
          status: 'failed', from: new Date(Date.now() - DAY).toISOString(), limit: 100, offset: 0,
          accessType: scope === 'all' ? undefined : scope,
        },
        { signal },
      );
      return strandedModels(items);
    },
    { resourceKey: scope, pollIntervalMs: 60_000 },
  );
  // 换渠道时先留着上一个渠道的，和页面上别的内容一起换。
  const [held, setHeld] = useState(failures.data);
  if (failures.data ? failures.data !== held : failures.error && held) setHeld(failures.data);
  const stranded = failures.data ?? (failures.error ? null : held);
  // 有没有路由接得住，只在有模型没选到通道时才查。
  const strays = (stranded?.size ?? 0) > 0;
  const routes = useDomainResource(['routes'], (signal) => api.getRoutesSummary({ signal }), { enabled: strays });
  const keyPower = useSwitches({ ...keySwitch, rows: keys ?? NO_KEYS, view });

  const read = useMemo(() => ({ loadedAt, keys, routes: routes.data }), [loadedAt, keys, routes.data]);
  const fixes = useFixes(read);

  const seen = <T,>(rows: readonly T[], on: (row: T) => boolean, placed: (row: T) => T) =>
    rows.map((row) => (on(row) ? row : placed(row)));
  const isOn = ({ status }: ManagementAccount) => status !== 'disabled';
  const items = enabled
    ? collectAttention({
      scope: shownScope,
      recent: recent ?? NO_CALLS,
      accounts: seen(accounts, isOn, power.placed),
      keys: seen(keyPower.rows, keySwitch.isOn, keyPower.placed),
      stranded: stranded ?? NONE_STRANDED,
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
    known: enabled && keys !== undefined,
    /** 该查的都查到了，才能说没有事要处理。 */
    ready: enabled && keys !== undefined && recent !== undefined && (stranded !== null || failures.error !== null) &&
      (!strays || routes.data !== null || routes.error !== null),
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
    editKey: (key: ManagementDownstreamKey, what: string, changes: Record<string, unknown>) =>
      void fixes.fix(`key:${key.id}`, what, (options) => api.updateManagementDownstreamKey(key.id, changes, options), keySwitch.domains),
    resetKey: (key: ManagementDownstreamKey) =>
      void fixes.fix(`key:${key.id}`, '没有重置', (options) => api.resetManagementDownstreamKeyUsage(key.id, options), keySwitch.domains),
  };
}

export type AttentionQueue = ReturnType<typeof useAttention>;
