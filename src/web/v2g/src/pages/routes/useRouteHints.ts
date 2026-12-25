import { useMemo } from 'react';
import { useDomainResource } from '@/app/domainResources';
import { api } from '../../../../api';

interface TokenGap {
  accountId: number;
  username: string | null;
  siteName: string;
}

interface TokenCandidates {
  modelsWithoutToken: Record<string, TokenGap[]>;
  modelsMissingTokenGroups: Record<string, (TokenGap & { missingGroups: string[] })[]>;
}

/** 站点上有这些模型，但这个连接没有能调用它们的令牌。 */
export interface MissingToken extends TokenGap {
  models: string[];
  /** 已有令牌，只差这些分组。 */
  groups: string[];
}

export function groupMissingTokens(data: TokenCandidates): MissingToken[] {
  const accounts = new Map<number, MissingToken>();
  const add = (model: string, gap: TokenGap, groups: string[]) => {
    const entry = accounts.get(gap.accountId) ?? {
      accountId: gap.accountId,
      username: gap.username,
      siteName: gap.siteName,
      models: [],
      groups: [],
    };
    if (!entry.models.includes(model)) entry.models.push(model);
    entry.groups = [...new Set([...entry.groups, ...groups])];
    accounts.set(gap.accountId, entry);
  };
  for (const [model, gaps] of Object.entries(data.modelsWithoutToken))
    for (const gap of gaps) add(model, gap, []);
  for (const [model, gaps] of Object.entries(data.modelsMissingTokenGroups))
    for (const gap of gaps) add(model, gap, gap.missingGroups);
  return [...accounts.values()].sort((left, right) => right.models.length - left.models.length);
}

/** 列表之外的补充信息，读取慢或失败都不影响路由本身。 */
export function useRouteHints(enabled: boolean) {
  const candidates = useDomainResource(
    ['tokens', 'accounts', 'models', 'routes'],
    (signal) => api.getModelTokenCandidates({ signal }) as Promise<TokenCandidates>,
    { enabled },
  );
  // 接口类型来自各站点的价格目录，服务端有缓存。
  const catalog = useDomainResource(
    ['models'],
    (signal) =>
      api.getModelsMarketplace({ scope: 'known', includePricing: true }, { signal, timeoutMs: 45_000 }),
    { enabled },
  );
  const missingTokens = useMemo(
    () => (candidates.data ? groupMissingTokens(candidates.data) : []),
    [candidates.data],
  );
  const endpointsByModel = useMemo(
    () =>
      new Map(
        (catalog.data?.models ?? [])
          .filter((model) => model.supportedEndpointTypes.length > 0)
          .map((model) => [model.name, model.supportedEndpointTypes]),
      ),
    [catalog.data],
  );
  return { missingTokens, endpointsByModel };
}
