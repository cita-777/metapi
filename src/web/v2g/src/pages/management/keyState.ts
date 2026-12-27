import type { ApiRequestOptions } from '../../../../api';
import type { DomainId } from '@/app/domainResources';
import type { BatchWrites } from '@/components/shared/useSwitches';
import { parseServerUtcDateTime } from '../../../../domain/displayFormat';
import { api, commandResult, failedItemsOf, type ManagementDownstreamKey } from './resourceQueries';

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

async function writeKeys(
  keys: readonly ManagementDownstreamKey[],
  on: boolean,
  options: ApiRequestOptions,
  expectedUpdatedAt?: Record<string, string>,
) {
  const ids = keys.map(({ id }) => id);
  const result = await api.batchDownstreamApiKeys({ ids, action: on ? 'enable' : 'disable', expectedUpdatedAt }, options);
  return { failed: failedItemsOf(commandResult(result)), updatedAtById: result.updatedAtById };
}

/** 启用和停用下游密钥。密钥页和仪表盘用同一套规则。 */
export const keySwitch = {
  isOn: ({ enabled }: ManagementDownstreamKey) => enabled,
  turn: (key: ManagementDownstreamKey, enabled: boolean): ManagementDownstreamKey => ({ ...key, enabled }),
  nameOf: ({ name }: ManagementDownstreamKey) => name,
  save: async (keys: readonly ManagementDownstreamKey[], on: boolean, options: ApiRequestOptions) =>
    (await writeKeys(keys, on, options)).failed,
  atOnce: 500,
  domains: KEY_DOMAINS,
};

/** 只用这批写入返回的时间，不能从刷新后的列表拿，否则可能撤销另一端刚做的改动。 */
export function keyBatch(): BatchWrites<ManagementDownstreamKey> {
  const committed: Record<string, string> = {};
  return {
    save: async (...args) => {
      const { failed, updatedAtById } = await writeKeys(...args);
      Object.assign(committed, updatedAtById);
      return failed;
    },
    undo: async (keys, on, options) => {
      const known = keys.filter(({ id }) => committed[id]);
      const missing = keys.filter(({ id }) => !committed[id]).map(({ id }) => ({ id, message: '未收到密钥更新时间，无法撤销' }));
      if (!known.length) return missing;
      const expected = Object.fromEntries(known.map(({ id }) => [id, committed[id]]));
      const { failed } = await writeKeys(known, on, options, expected);
      return [...missing, ...failed];
    },
  };
}
