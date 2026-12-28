import type { ApiRequestOptions } from '../../../../api';
import type { DomainId } from '@/app/domainResources';
import { parseServerUtcDateTime } from '../../../../domain/displayFormat';
import { api, BATCH_LIMIT, commandResult, failedItemsOf, type ManagementDownstreamKey } from './resourceQueries';

export const KEY_DOMAINS: DomainId[] = ['downstreamKeys', 'routes'];

/** 用掉了几成。没有上限时为 null，上限是 0 时算用完。 */
export const shareOf = (used: number, limit: number | null) =>
  limit === null ? null : limit === 0 ? 1 : used / limit;

/** 密钥现在不能用的原因；能用时为空。 */
export function keyProblem(key: ManagementDownstreamKey, now = Date.now()): string {
  const expiry = parseServerUtcDateTime(key.expiresAt);
  if (expiry && expiry.getTime() <= now) return '已过期';
  if ((shareOf(key.usedCost, key.maxCost) ?? 0) >= 1) return '额度已用完';
  if ((shareOf(key.usedRequests, key.maxRequests) ?? 0) >= 1) return '请求次数已用完';
  return '';
}

/** 启用和停用下游密钥。密钥页和仪表盘用同一套规则。 */
export const keySwitch = {
  isOn: ({ enabled }: ManagementDownstreamKey) => enabled,
  turn: (key: ManagementDownstreamKey, enabled: boolean): ManagementDownstreamKey => ({ ...key, enabled }),
  nameOf: ({ name }: ManagementDownstreamKey) => name,
  save: async (keys: readonly ManagementDownstreamKey[], on: boolean, options: ApiRequestOptions) => {
    const ids = keys.map(({ id }) => id);
    const result = await api.batchDownstreamApiKeys({ ids, action: on ? 'enable' : 'disable' }, options);
    return failedItemsOf(commandResult(result), ids);
  },
  atOnce: BATCH_LIMIT,
  stopOnError: true,
  domains: KEY_DOMAINS,
};
