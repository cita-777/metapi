import type { ReactNode } from 'react';
import { EnumLabel } from '@/components/shared/EnumLabel';
import type { InsightLog } from '../../../../api';
import { formatInteger, formatUsd } from '../../../../domain/displayFormat';
import { billingOf } from './logPresentation';

function Line({ label, tokens, price, cost }: { label: string; tokens?: number | null; price?: number; cost?: number }) {
  if (!tokens) return null;
  const each = price !== undefined && `× ${formatUsd(price, { exact: true })}/M`;
  return (
    <div className="contents">
      <dt className="cb-muted whitespace-nowrap">{label}</dt>
      <dd className="text-right">{formatInteger(tokens)}</dd>
      <dd title={each || undefined} className="cb-faint truncate text-xs">{each}</dd>
      <dd title={cost === undefined ? undefined : formatUsd(cost, { exact: true })} className="text-right font-medium">
        {cost === undefined ? 'Token' : formatUsd(cost)}
      </dd>
    </div>
  );
}

function Note({ label, children, strong }: { label: string; children: ReactNode; strong?: boolean }) {
  return (
    <div className={strong ? 'contents font-semibold' : 'contents'}>
      <dt className={strong ? 'whitespace-nowrap' : 'cb-muted whitespace-nowrap'}>{label}</dt>
      <dd className="col-span-3 text-right">{children}</dd>
    </div>
  );
}

/** 这次用了多少、花了多少，像一张小票：用量乘单价，最下面是合计。没有计费明细的只写用量。 */
export function UsageBill({ log }: { log: InsightLog }) {
  const billing = billingOf(log);
  const { promptTokens, completionTokens, totalTokens, usageSource } = log;
  const other = totalTokens !== null && totalTokens !== (promptTokens ?? 0) + (completionTokens ?? 0);
  if (!promptTokens && !completionTokens && !totalTokens && !billing) return null;
  return (
    <dl className="grid grid-cols-[auto_1fr_minmax(0,auto)_auto] items-baseline gap-x-3 gap-y-2 max-sm:gap-x-2 text-control tabular-nums">
      {billing ? (
        <>
          <Line label="输入" tokens={billing.usage.billablePromptTokens} price={billing.breakdown.inputPerMillion} cost={billing.breakdown.inputCost} />
          <Line label="缓存读取" tokens={billing.usage.cacheReadTokens} price={billing.breakdown.cacheReadPerMillion} cost={billing.breakdown.cacheReadCost} />
          <Line label="缓存写入" tokens={billing.usage.cacheCreationTokens} price={billing.breakdown.cacheCreationPerMillion} cost={billing.breakdown.cacheCreationCost} />
          <Line label="输出" tokens={billing.usage.completionTokens} price={billing.breakdown.outputPerMillion} cost={billing.breakdown.outputCost} />
        </>
      ) : (
        <>
          <Line label="输入" tokens={promptTokens} />
          <Line label="输出" tokens={completionTokens} />
        </>
      )}
      {/* 等于输入加输出时不重复写。 */}
      {other && <Note label="总 Token">{formatInteger(totalTokens)}</Note>}
      {billing?.pricing.groupRatio != null && billing.pricing.groupRatio !== 1 && <Note label="分组倍率">{`× ${billing.pricing.groupRatio}`}</Note>}
      {billing?.breakdown.totalCost != null && <Note label="合计" strong>{formatUsd(billing.breakdown.totalCost, { exact: true })}</Note>}
      {usageSource && usageSource !== 'unknown' && (
        <Note label="计费依据"><span className="cb-muted"><EnumLabel kind="usageSource" value={usageSource} /></span></Note>
      )}
    </dl>
  );
}
