import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import { api } from '../../../../api';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { isAbortError } from '../../../../components/useAsyncResource';
import { invalidateDomains } from '@/app/domainResources';
import { toast } from '@/components/ui/toast';
import type { ManagementAccount } from '../management/resourceQueries';

export interface Probe {
  busy?: boolean;
  /** 通过时用的是哪个模型、多久有结果。 */
  passed?: { model: string; latency: number | null; at: string };
  error?: string | Error;
  /** 测完时这个连接的健康状态。 */
  seen?: string;
}

interface ProbeReceipt {
  details: { modelName: string; status: string; latencyMs: number | null; reason?: string }[];
}

const healthOf = ({ runtimeHealth }: ManagementAccount) => `${runtimeHealth.state} ${runtimeHealth.checkedAt}`;

/** 用这个连接真实地调用一次模型。 */
async function measure({ id, siteId }: ManagementAccount, signal: AbortSignal): Promise<Pick<Probe, 'passed' | 'error'>> {
  try {
    const { details }: ProbeReceipt = await api.probeSiteNow(siteId, { scope: 'single', accountId: id }, { signal });
    const passed = details.find(({ status }) => status === 'supported');
    if (passed) return { passed: { model: passed.modelName, latency: passed.latencyMs, at: new Date().toISOString() } };
    const [sample] = details;
    return { error: sample?.reason || (sample ? `模型 ${sample.modelName} 不可用` : '站点没有返回结果') };
  } catch (error) {
    return { error: error instanceof Error ? error : '操作失败' };
  }
}

/** 测速。几个站点同时测，哪个先有结果就先显示哪个，离开页面也会做完。 */
export function useProbes(accounts: readonly ManagementAccount[]) {
  const [probes, setProbes] = useState<ReadonlyMap<number, Probe>>(new Map());
  const live = useRef({ accounts, mounted: false, running: new Set<number>() });
  useLayoutEffect(() => {
    live.current.accounts = accounts;
  });
  useLayoutEffect(() => {
    const { current } = live;
    current.mounted = true;
    return () => {
      current.mounted = false;
    };
  }, []);

  const probe = useCallback(async (wanted: readonly ManagementAccount[]) => {
    const { current } = live;
    const { running } = current;
    const session = getAuthSession();
    const due = wanted.filter(({ id }) => !running.has(id));
    if (due.length === 0) return;
    for (const { id } of due) running.add(id);
    setProbes((probed) => new Map([...probed, ...due.map(({ id }) => [id, { busy: true }] as const)]));
    const results = await Promise.all(
      due.map(async (account) => {
        const result = await measure(account, session.signal);
        running.delete(account.id);
        const seen = healthOf(current.accounts.find(({ id }) => id === account.id) ?? account);
        setProbes((probed) => new Map(probed).set(account.id, { ...result, seen }));
        // 没通过时服务器会停用这个模型、更新路由，全部测完再重新读取。
        if (running.size === 0) invalidateDomains(['sites', 'accounts', 'models', 'routes'], session);
        return { name: account.site.name, error: result.error };
      }),
    );
    if (current.mounted || !isCurrentAuthSession(session)) return;
    const failures = results.flatMap(({ name, error }) => (error && !isAbortError(error) ? [{ name, error }] : []));
    if (failures.length > 0) toast.failed('测速没有通过', failures);
  }, []);

  return {
    busy: [...probes.values()].some(({ busy }) => busy),
    probe: (wanted: readonly ManagementAccount[]) => void probe(wanted),
    /** 最近一次测速。之后这个连接又检测过，就以新的状态为准。 */
    probeOf: (account: ManagementAccount): Probe | undefined => {
      const latest = probes.get(account.id);
      if (!latest || latest.busy || latest.seen === healthOf(account)) return latest;
      return latest.error && account.runtimeHealth.state === 'unhealthy' ? latest : undefined;
    },
  };
}

export type Probes = ReturnType<typeof useProbes>;
