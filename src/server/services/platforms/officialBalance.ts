import { fetch } from 'undici';
import { z } from 'zod';
import type { BalanceConversion, OfficialBalanceProvider } from '../../../shared/officialBalance.js';
import { config } from '../../config.js';
import { isRecord } from '../../shared/values.js';
import { withSiteRecordProxyRequestInit, type SiteProxyConfigLike } from '../siteProxy.js';
import type { BalanceInfo } from './base.js';

const amount = z.string().trim().regex(/^[+-]?\d+(?:\.\d+)?$/).transform(Number).pipe(z.number().finite());
const deepSeekBalance = z.object({
  code: z.literal(0).optional(),
  is_available: z.boolean(),
  balance_infos: z.array(z.object({
    currency: z.enum(['CNY', 'USD']),
    total_balance: amount,
    granted_balance: amount,
    topped_up_balance: amount,
  })).min(1),
});
const kimiBalance = z.object({
  code: z.literal(0),
  status: z.literal(true),
  scode: z.string().trim().min(1),
  currency: z.string().optional(),
  data: z.object({
    currency: z.string().optional(),
    available_balance: z.number().finite(),
    voucher_balance: z.number().finite().nonnegative(),
    cash_balance: z.number().finite(),
  }),
});

function parseAmounts(provider: OfficialBalanceProvider, body: unknown) {
  if (isRecord(body) && body.error != null) throw new Error('上游返回余额查询错误');
  if (isRecord(body) && typeof body.code === 'number' && body.code !== 0) {
    throw new Error(`余额查询失败（业务码 ${body.code}）`);
  }
  if (provider.currency !== 'multi') {
    const result = kimiBalance.safeParse(body);
    if (!result.success) throw new Error('Kimi 余额查询失败或返回的余额字段无效');
    if ([result.data.currency, result.data.data.currency].some((value) => value !== undefined && value !== provider.currency)) {
      throw new Error('Kimi 返回的余额币种与站点不符');
    }
    // 现金为负时不一定能用现金和代金券相加得出可用余额。
    return { [provider.currency]: result.data.data.available_balance };
  }

  const result = deepSeekBalance.safeParse(body);
  if (!result.success) throw new Error('DeepSeek 返回的余额字段或币种无效');
  const amounts: Partial<Record<'USD' | 'CNY', number>> = {};
  for (const row of result.data.balance_infos) {
    if (row.currency in amounts) throw new Error('DeepSeek 返回了重复的余额币种');
    amounts[row.currency] = row.total_balance;
  }
  return amounts;
}

export async function readOfficialBalance(
  provider: OfficialBalanceProvider,
  apiKey: string,
  site?: SiteProxyConfigLike,
): Promise<BalanceInfo> {
  const signal = AbortSignal.timeout(10_000);
  // 原站点可能使用 /anthropic 路径。沿用该记录的代理，不继承推理端点的自定义请求头。
  const options = withSiteRecordProxyRequestInit({ proxyUrl: site?.proxyUrl, useSystemProxy: site?.useSystemProxy }, {
    method: 'GET', redirect: 'error', signal, headers: { Authorization: `Bearer ${apiKey}` },
  });
  const response = await fetch(provider.origin + provider.path, options).catch(() => {
    throw new Error(signal.aborted ? '余额查询超时' : '无法连接官方余额接口，请检查网络和代理设置');
  });
  if (!response.ok) {
    await response.body?.cancel().catch(() => {});
    const { status } = response;
    if (status === 401 || status === 403) throw new Error(`余额查询失败（HTTP ${status}），请核对 API Key 所属站点和余额权限`);
    if (status === 429) throw new Error(`余额查询失败（HTTP ${status}），请求过于频繁，请稍后再试`);
    throw new Error(`余额查询失败（HTTP ${status}）`);
  }
  const body: unknown = await response.json().catch(() => {
    throw new Error(signal.aborted ? '余额查询超时' : '余额接口未返回有效的 JSON');
  });
  const { CNY: cny, USD: usd } = parseAmounts(provider, body);
  const cnyPerUsd = config.balanceCnyPerUsd;
  const balance = (usd ?? 0) + (cny === undefined ? 0 : cny / cnyPerUsd);
  if (!Number.isFinite(balance)) throw new Error('折算后的余额超出有效范围');
  const balanceConversion: BalanceConversion | undefined = cny === undefined ? undefined
    : { cny, cnyPerUsd, ...(usd === undefined ? {} : { usd }) };
  return { currency: 'USD', balance, used: null, quota: null, ...(balanceConversion && { balanceConversion }) };
}
