import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, type MarketplaceModel, type RouteSummary } from '../../../../api';
import { getAuthSession } from '../../../../authSession';
import { isAbortError } from '../../../../components/useAsyncResource';
import { invalidateDomains, useDomainResource } from '@/app/domainResources';
import { toast } from '@/components/ui/toast';
import { resolveBrand } from '@/lib/modelPresentation';
import type { Model, Status } from '@/types';

export type ModelView = Model & { detail: MarketplaceModel };
export type ModelConnection = {
  id: string;
  name: string;
  site: string;
  siteId: string;
  platform: string;
  type: 'API Key' | '账号' | 'OAuth';
  status: Status;
  /** 凭据已失效，要先更新凭据才能启用。 */
  expired: boolean;
  latency: number | null;
  balance: number | null;
  available: boolean;
  tokens: MarketplaceModel['accounts'][number]['tokens'];
};
type Access = { connections: ModelConnection[]; sites: Set<string>; activeCount: number };

export function projectModelsResources(
  data: { marketplace: { models: MarketplaceModel[] }; routes: RouteSummary[] } | null,
) {
  const models: ModelView[] = (data?.marketplace.models ?? []).map((model) => {
    const tokenPrices = model.pricingSources
      .flatMap((source) => Object.values(source.groupPricing))
      .filter((price) => price.quotaType === 0);
    const inputs = tokenPrices.flatMap((price) =>
      price.inputPerMillion === undefined ? [] : [price.inputPerMillion],
    );
    const outputs = tokenPrices.flatMap((price) =>
      price.outputPerMillion === undefined ? [] : [price.outputPerMillion],
    );
    return {
      id: model.name,
      name: model.name,
      provider: resolveBrand(model.name)?.name ?? '其他',
      input: inputs.length ? Math.min(...inputs) : null,
      output: outputs.length ? Math.min(...outputs) : null,
      ctx: model.contextLength ? model.contextLength.toLocaleString() : '',
      tags: model.tags,
      detail: model,
    };
  });
  const modelAccess = new Map<string, Access>();
  const connections = new Map<string, ModelConnection>();
  const routesByModelId = new Map<string, RouteSummary[]>();
  for (const model of models) {
    const offered: ModelConnection[] = model.detail.accounts.map((account) => ({
      id: String(account.id),
      name: account.username ?? `账号 ${account.id}`,
      site: account.site,
      siteId: String(account.siteId ?? ''),
      platform: account.platform ?? '',
      type: account.oauthProvider
        ? 'OAuth'
        : account.credentialMode === 'apikey'
          ? 'API Key'
          : '账号',
      status: account.status === 'active' ? 'ok' : account.status === 'expired' ? 'error' : 'off',
      expired: account.status === 'expired',
      latency: account.latency,
      balance: account.balance,
      available:
        account.available === true &&
        account.siteStatus === 'active' &&
        account.status === 'active',
      tokens: account.tokens,
    }));
    offered.forEach((connection) => connections.set(connection.id, connection));
    if (offered.length)
      modelAccess.set(model.id, {
        connections: offered,
        sites: new Set(offered.map((connection) => connection.siteId)),
        activeCount: offered.filter((connection) => connection.available).length,
      });
    const ids = new Set(model.detail.routeIds ?? []);
    routesByModelId.set(
      model.id,
      (data?.routes ?? []).filter((route) => ids.has(route.id)),
    );
  }
  return {
    models,
    modelById: new Map(models.map((model) => [model.id, model])),
    modelAccess,
    routesByModelId,
    connections: [...connections.values()],
  };
}

export function useModelsResources() {
  const resource = useDomainResource(
    ['models', 'accounts', 'routes', 'tokens', 'oauth', 'sites'],
    async (signal) => {
      const [marketplace, routes] = await Promise.all([
        api.getModelsMarketplace(
          { scope: 'known', includePricing: true },
          { signal, timeoutMs: 45_000 },
        ),
        api.getRoutesSummary({ signal }),
      ]);
      return { marketplace, routes };
    },
  );
  const projection = useMemo(() => projectModelsResources(resource.data), [resource.data]);
  const mutations = useRef<AbortController | null>(null);
  const [saving, setSaving] = useState(false);
  useEffect(() => () => mutations.current?.abort(), []);
  const toggleAccounts = useCallback(
    async (ids: string[], enabled: boolean) => {
      if (mutations.current || !ids.length) return;
      const controller = new AbortController();
      mutations.current = controller;
      setSaving(true);
      const session = getAuthSession();
      try {
        const result: {
          success: boolean;
          successIds: number[];
          failedItems: Array<{ id: number; message: string }>;
        } = await api.batchUpdateAccounts(
          { ids: ids.map(Number), action: enabled ? 'enable' : 'disable' },
          { signal: controller.signal },
        );
        invalidateDomains(['accounts', 'models', 'routes', 'tokens', 'oauth'], session);
        await resource.reload({ silent: true });
        if (result.failedItems.length) {
          toast.error(
            `已完成 ${result.successIds.length} 项；失败：${result.failedItems.map((item) => `${item.id}: ${item.message}`).join('；')}`,
          );
          return;
        }
        toast.success(enabled ? '连接已启用' : '连接已停用');
      } catch (error) {
        if (!controller.signal.aborted && !isAbortError(error))
          toast.error(error instanceof Error ? error : '账号状态更新失败');
      } finally {
        if (!controller.signal.aborted) setSaving(false);
        mutations.current = null;
      }
    },
    [resource.reload],
  );
  return { ...projection, resource, saving, toggleAccounts };
}

export type ModelsResources = ReturnType<typeof useModelsResources>;
