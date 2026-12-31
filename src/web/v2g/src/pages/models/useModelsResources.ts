import { useMemo } from 'react';
import { api, type MarketplaceModel, type RouteSummary } from '../../../../api';
import { useDomainResource } from '@/app/domainResources';
import { useSwitches } from '@/components/shared/useSwitches';
import { resolveBrand } from '@/lib/modelPresentation';
import type { Status } from '@/types';
import { modelNamesByRoute } from '../management/modelRoutes';
import { useI18n } from '../../../../i18n';
import { connectionNamer, readConnections, type ConnectionNamer } from '../management/connectionNames';
import { connectionSwitch } from '../management/useConnectionSwitches';

type MarketplaceAccount = MarketplaceModel['accounts'][number];

export type ModelView = {
  id: string;
  provider: string;
  input: number | null;
  output: number | null;
  detail: MarketplaceModel;
};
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
  /** 站点停用时，连接启用了也不能用。 */
  siteOff: boolean;
  latency: number | null;
  balance: number | null;
  available: boolean;
  tokens: MarketplaceAccount['tokens'];
};
type Access = {
  connections: ModelConnection[];
  sites: Set<string>;
  activeCount: number;
  /** 归类用的：刚拨过开关的连接还按拨动之前算，换筛选之前模型留在原来的分段里。 */
  usable: boolean;
};

const canServe = ({ available, siteStatus }: MarketplaceAccount, status?: string) =>
  available === true && siteStatus === 'active' && status === 'active';

export function projectModels(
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
      provider: resolveBrand(model.name)?.name ?? '其他',
      input: inputs.length ? Math.min(...inputs) : null,
      output: outputs.length ? Math.min(...outputs) : null,
      detail: model,
    };
  });
  const modelById = new Map(models.map(model => [model.id, model]));
  const matches = modelNamesByRoute(Array.from(modelById.values(), model => model.detail));
  const routesByModelId = new Map<string, RouteSummary[]>(models.map(model => [model.id, []]));
  // 两个页面分别沿原列表遍历，保持路由和模型各自的展示顺序。
  for (const route of data?.routes ?? []) {
    for (const id of matches.get(route.id) ?? []) routesByModelId.get(id)?.push(route);
  }
  return { models, modelById, routesByModelId };
}

/** 各个模型由哪些连接提供。同一个连接在每个模型里的延迟和令牌不同，启用状态是同一个。 */
export function projectAccess(
  models: readonly ModelView[],
  accounts: readonly MarketplaceAccount[],
  nameOf: ConnectionNamer,
  placed: (account: MarketplaceAccount) => MarketplaceAccount = (account) => account,
): Map<string, Access> {
  const states = new Map(accounts.map((account) => [account.id, { now: account.status, was: placed(account).status }]));
  const modelAccess = new Map<string, Access>();
  for (const { id, detail } of models) {
    if (detail.accounts.length === 0) continue;
    const connections = detail.accounts.map((account): ModelConnection => {
      const status = states.get(account.id)?.now;
      return {
        id: String(account.id),
        name: nameOf(account.id, account.username),
        site: account.site,
        siteId: String(account.siteId ?? ''),
        platform: account.platform ?? '',
        type: account.oauthProvider
          ? 'OAuth'
          : account.credentialMode === 'apikey'
            ? 'API Key'
            : '账号',
        status: status === 'active' ? 'ok' : status === 'expired' ? 'error' : 'off',
        expired: status === 'expired',
        siteOff: account.siteStatus === 'disabled',
        latency: account.latency,
        balance: account.balance,
        available: canServe(account, status),
        tokens: account.tokens,
      };
    });
    modelAccess.set(id, {
      connections,
      sites: new Set(connections.map((connection) => connection.siteId)),
      activeCount: connections.filter((connection) => connection.available).length,
      usable: detail.accounts.some((account) => canServe(account, states.get(account.id)?.was)),
    });
  }
  return modelAccess;
}

/** 提供模型的所有连接，同一个只算一次。 */
export function accountsOf(models: readonly ModelView[]): MarketplaceAccount[] {
  return [...new Map(models.flatMap(({ detail }) => detail.accounts).map((account) => [account.id, account])).values()];
}

/** `view` 是当前的筛选、排序和页码，`inspected` 是正在看详情的模型。 */
export function useModelsResources({ view, inspected }: { view: string; inspected: string | null }) {
  const { t } = useI18n();
  const resource = useDomainResource(
    ['models', 'accounts', 'routes', 'tokens', 'oauth', 'sites'],
    async (signal) => {
      const [marketplace, routes, connections] = await Promise.all([
        api.getModelsMarketplace(
          { scope: 'known', includePricing: true },
          { signal, timeoutMs: 45_000 },
        ),
        api.routes.summary({ signal }),
        readConnections({ signal }),
      ]);
      return { marketplace, routes, connections };
    },
  );
  const projection = useMemo(() => projectModels(resource.data), [resource.data]);
  const accounts = useMemo(() => accountsOf(projection.models), [projection]);
  const nameOf = useMemo(() => connectionNamer(resource.data?.connections ?? [], t), [resource.data, t]);
  const power = useSwitches<MarketplaceAccount>({
    ...connectionSwitch,
    rows: accounts,
    nameOf: ({ id, username }) => nameOf(id, username),
    view,
    drawer: inspected ?? '',
  });
  const modelAccess = useMemo(
    () => projectAccess(projection.models, power.rows, nameOf, power.placed),
    [projection, power.rows, nameOf, power.placed],
  );
  return { ...projection, modelAccess, resource, power };
}

export type ModelsResources = ReturnType<typeof useModelsResources>;
