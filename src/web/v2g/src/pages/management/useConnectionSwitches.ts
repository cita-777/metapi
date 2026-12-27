import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import type { ApiRequestOptions } from '../../../../api';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { isAbortError } from '../../../../components/useAsyncResource';
import { isRecord } from '../../../../valueHelpers';
import { invalidateDomains, type DomainId } from '@/app/domainResources';
import { inTurn } from '@/components/shared/inTurn';
import type { Failure } from '@/components/shared/RowFailure';
import { useSwitches } from '@/components/shared/useSwitches';
import { toast } from '@/components/ui/toast';
import {
  api,
  commandFailures,
  commandResult,
  discoverModels,
  discoveredModelCount,
  failedItemsOf,
  type ManagementAccount,
} from './resourceQueries';

export const CONNECTION_DOMAINS: DomainId[] = ['accounts', 'oauth', 'sites', 'tokens', 'models', 'routes'];

/** 已经排好一次补建的登录会话。 */
let catchingUp: object | undefined;

/** 批量启用时服务器不会更新路由，做完再补一次。连着启用几批只补一次。 */
export function catchUpRoutes() {
  const session = getAuthSession();
  if (catchingUp === session) return;
  catchingUp = session;
  inTurn(
    async () => {
      catchingUp = undefined;
      if (!isCurrentAuthSession(session)) return;
      commandResult(await api.rebuildRoutes(false, true, { signal: session.signal }));
      invalidateDomains(['routes', 'models'], session);
    },
    { behind: true },
  ).catch((error: unknown) => {
    if (isAbortError(error) || !isCurrentAuthSession(session)) return;
    toast.failed('路由没有更新', [{ error: error instanceof Error ? error : '操作失败' }]);
  });
}

interface Switchable {
  id: number;
  status?: string | null;
}

/** 启用和停用连接。站点、OAuth、仪表盘和模型页用同一套规则。 */
export const connectionSwitch = {
  /** 凭据失效的也算开着，批量停用时才会真的停用。 */
  isOn: ({ status }: Switchable) => status !== 'disabled',
  turn: <T extends Switchable>(account: T, on: boolean): T => ({ ...account, status: on ? 'active' : 'disabled' }),
  blocked: ({ status }: Switchable, on: boolean) =>
    on && status === 'expired' ? '凭据已失效，请先更新凭据' : undefined,
  save: async (accounts: readonly Switchable[], on: boolean, options: ApiRequestOptions) => {
    const [only, ...rest] = accounts;
    if (!only) return [];
    if (rest.length === 0) {
      commandResult(await api.updateManagementAccount(only.id, { status: on ? 'active' : 'disabled' }, options));
      return [];
    }
    const ids = accounts.map(({ id }) => id);
    const result = commandResult(await api.batchUpdateAccounts({ ids, action: on ? 'enable' : 'disable' }, options));
    const failed = failedItemsOf(result);
    if (on && failed.length < accounts.length) catchUpRoutes();
    return failed;
  },
  domains: CONNECTION_DOMAINS,
};

interface Reading {
  error?: string | Error;
  /** 读完时手里的那份数据，换了新的一份才有模型数量。 */
  until?: unknown;
}

/** 没有读到模型的原因。 */
function unreadReason(receipt: Record<string, unknown>): string | Error {
  const [failure] = commandFailures(receipt);
  if (failure) return failure.error;
  const { coverageRefresh } = receipt;
  const [row] = isRecord(coverageRefresh) && Array.isArray(coverageRefresh.refresh) ? coverageRefresh.refresh : [];
  return (isRecord(row) && typeof row.errorMessage === 'string' && row.errorMessage) || '站点没有返回模型';
}

/** 读取模型要请求站点，可能等一会儿。逐个读取，正在读和没读到的都写在那一行，离开页面也会读完。 */
function useModelReading(accounts: readonly ManagementAccount[], view: string) {
  const [readings, setReadings] = useState<ReadonlyMap<number, Reading>>(new Map());
  const live = useRef({ accounts, view, mounted: false, wanted: new Map<number, object>() });
  useLayoutEffect(() => {
    live.current.accounts = accounts;
  });
  useLayoutEffect(() => {
    live.current.view = view;
    setReadings((current) =>
      [...current.values()].some(({ error }) => error) ? new Map([...current].filter(([, { error }]) => !error)) : current,
    );
  }, [view]);
  useLayoutEffect(() => {
    const { current } = live;
    current.mounted = true;
    return () => {
      current.mounted = false;
    };
  }, []);
  const mark = useCallback((id: number, reading?: Reading) => {
    setReadings((current) => {
      const next = new Map(current);
      if (reading) next.set(id, reading);
      else next.delete(id);
      return next;
    });
  }, []);

  const read = useCallback(
    async ({ id, displayName: name }: ManagementAccount) => {
      const { current } = live;
      if (current.wanted.has(id)) return;
      const mine = {};
      const session = getAuthSession();
      const place = current.view;
      const isMine = () => current.wanted.get(id) === mine && isCurrentAuthSession(session);
      current.wanted.set(id, mine);
      mark(id, {});
      let error: string | Error | undefined;
      try {
        error = await inTurn(
          async () => {
            const account = current.accounts.find((item) => item.id === id);
            if (!account || account.hasModelKey === false || !isMine()) return undefined;
            const receipt = await discoverModels(id, account.identityRevision, { signal: session.signal });
            invalidateDomains(['accounts', 'tokens', 'models', 'routes'], session);
            return discoveredModelCount(receipt) ? undefined : unreadReason(receipt);
          },
          { behind: true },
        );
      } catch (failure) {
        error = failure instanceof Error ? failure : '操作失败';
      }
      // 读到一半又停用了，或者已经退出登录，结果就不用说了。
      if (!isMine()) return;
      current.wanted.delete(id);
      if (!error) mark(id, { until: current.accounts });
      else if (current.mounted && current.view === place) mark(id, { error });
      else {
        mark(id);
        toast.failed('没有读到模型', [{ name, error }]);
      }
    },
    [mark],
  );

  return {
    read: (account: ManagementAccount) => void read(account),
    /** 停用以后不用再读。 */
    drop: (dropped: readonly ManagementAccount[]) => {
      for (const { id } of dropped) {
        live.current.wanted.delete(id);
        mark(id);
      }
    },
    isReading: ({ id }: ManagementAccount): boolean => {
      const reading = readings.get(id);
      return reading !== undefined && !reading.error && (reading.until === undefined || reading.until === accounts);
    },
    failure: (account: ManagementAccount): Failure | undefined => {
      const error = readings.get(account.id)?.error;
      return error && account.modelCount === 0
        ? { what: '没有读到模型', error, retry: () => void read(account) }
        : undefined;
    },
  };
}

/** 连接的开关。启用后接着读取还没有读过的模型，不读到就不能参与路由。 */
export function useConnectionSwitches(
  accounts: readonly ManagementAccount[],
  { view, implied }: { view: string; implied?: (account: ManagementAccount) => ManagementAccount },
) {
  const models = useModelReading(accounts, view);
  const power = useSwitches<ManagementAccount>({
    ...connectionSwitch,
    rows: accounts,
    implied,
    nameOf: ({ displayName }) => displayName,
    onSaved: (saved, on) => {
      if (on) saved.filter(({ modelCount, hasModelKey }) => modelCount === 0 && hasModelKey !== false).forEach(models.read);
      else models.drop(saved);
    },
    view,
  });
  return {
    ...power,
    failure: (account: ManagementAccount) => power.failure(account) ?? models.failure(account),
    models: {
      ...models,
      isReading: (account: ManagementAccount) =>
        models.isReading(account) ||
        // 启用还没有保存完，读取马上就开始，中间不闪出“读取模型”。
        (power.saving(account) && account.status === 'active' && account.modelCount === 0 && account.hasModelKey !== false),
    },
  };
}

export type ConnectionSwitches = ReturnType<typeof useConnectionSwitches>;
