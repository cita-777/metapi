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
  if (state === 'off') return { short: '客户端断开', hint: '客户端提前断开了连接。' };
  if (hadNoChannel(log)) return { short: '没有可用的通道', hint: '没有启用的连接提供这个模型。请检查模型名和连接。' };
  const status = log.httpStatus ?? 0;
  if (log.terminationReason === 'timeout')
    return { short: '上游超时', hint: '上游响应超时。可以换一个连接，或在系统设置里调大超时。' };
  if (status === 401 || status === 403)
    return { short: '上游拒绝调用', hint: '通常是凭据失效，或账号没有这个模型的权限。' };
  if (status === 402 || status === 429)
    return { short: '额度用完或限流', hint: '上游限制了调用，通常是额度用完或请求太频繁。' };
  if (status === 404)
    return { short: '上游没有这个模型', hint: '上游没有这个模型或接口。请检查站点地址，并重新读取模型。' };
  if (status >= 500) return { short: '上游出错', hint: '上游服务出错，通常过一会儿会恢复。' };
  return { short: '调用失败', hint: '' };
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
