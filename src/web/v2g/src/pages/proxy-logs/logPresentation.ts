import type { LampState } from '@/components/shared/Lamps';
import type { InsightLog, ProxyLogBillingDetails } from '../../../../api';
import { isRecord } from '../../../../valueHelpers';

/** 灯色：红=失败，琥珀=这条通道失败、已换其他通道，暗=客户端自己断开。 */
export function logLamp(log: InsightLog): LampState {
  if (log.terminationReason === 'client_abort') return 'off';
  if (log.status === 'retried') return 'warn';
  return log.status === 'failed' ? 'error' : 'on';
}

/** 请求没有选到通道，也就没有连接和站点。 */
export const hadNoChannel = (log: InsightLog) =>
  log.status === 'failed' && log.accountId === null && log.channelId === null;

/** 没有成功的原因：short 写在列表里，hint 写在详情里。按上游状态码推断，原始错误始终在详情里。 */
export function failureOf(log: InsightLog): { short: string; hint: string } | null {
  const state = logLamp(log);
  if (state === 'on') return null;
  if (state === 'off') return { short: '客户端断开', hint: '通常是在客户端按了停止，或者客户端自己等超时了' };
  if (hadNoChannel(log)) return { short: '没有可用的通道', hint: '没有启用的连接提供这个模型，请检查模型名和连接' };
  const status = log.httpStatus ?? 0;
  if (log.terminationReason === 'timeout')
    return { short: '上游超时', hint: '可以换一个连接，或在系统设置里调大超时' };
  if (status === 401 || status === 403)
    return { short: '上游拒绝调用', hint: '通常是凭据失效，或账号没有这个模型的权限' };
  if (status === 402 || status === 429)
    return { short: '额度用完或限流', hint: '可以等额度恢复，或在路由里加一条备用通道' };
  if (status === 404)
    return { short: '上游没有这个模型', hint: '可以检查站点地址，或重新读取模型' };
  if (status >= 500) return { short: '上游出错', hint: '通常过一会儿就会恢复' };
  return { short: '调用失败', hint: '' };
}

/** 彻底失败后先去哪里看：凭据和额度看连接，没有模型的看路由，其余多半再试一次就好。 */
export function cureOf(log: InsightLog): 'connection' | 'route' | 'retry' {
  if (hadNoChannel(log) || log.httpStatus === 404) return 'route';
  return log.accountId && [401, 402, 403, 429].includes(log.httpStatus ?? 0) ? 'connection' : 'retry';
}

/** 耗时从几十毫秒到几分钟都有，用对数换算成 0 到 1 的高度。 */
export function latencyLevel(ms: number | null): number {
  if (!ms || ms <= 100) return 0;
  return Math.min(1, Math.log(ms / 100) / Math.log(1200));
}

/** 日志只记录了密钥的编号，密钥删除后没有名称可以显示。 */
export const deletedKeyLabel = (id: number) => `已删除的密钥 #${id}`;

/** 计费明细。早期的日志没有。 */
export function billingOf(log: InsightLog): ProxyLogBillingDetails {
  const value = log.billingDetails;
  return isRecord(value) && isRecord(value.usage) && isRecord(value.pricing) && isRecord(value.breakdown)
    ? (value as unknown as ProxyLogBillingDetails)
    : null;
}
