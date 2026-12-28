import { useI18n } from '@/i18n';
import { useDomainResource } from '@/app/domainResources';
import { CorbelSegmented } from '@/components/ui/corbel-dashboard';
import { SpecFigures } from '@/components/shared/Specs';
import { formatCompactNumber, formatInteger, formatUsd } from '../../../../domain/displayFormat';
import { ResourceFeedback } from './ResourceFeedback';
import { api } from './resourceQueries';
import type { TrendRange } from './keyTrend';

/** 只在展开时读取。按实际显示的密钥 ID 汇总，避免服务端的搜索范围与卡片不一致。 */
export function KeySummary({ ids, range, onRangeChange }: {
  ids: number[];
  range: TrendRange;
  onRangeChange: (range: TrendRange) => void;
}) {
  const { t } = useI18n();
  const resource = useDomainResource(['usage', 'downstreamKeys'], async (signal) => {
    const result = await api.getDownstreamApiKeysSummary({ range }, { signal });
    const usageByKey = new Map(result.items.map(({ id, rangeUsage }) => [id, rangeUsage]));
    if (usageByKey.size !== result.items.length) throw new Error('密钥用量记录重复，请刷新后重试');
    return usageByKey;
  }, { resourceKey: range });
  const usage = ids.map((id) => resource.data?.get(id));
  const missing = resource.data && usage.some((row) => !row);
  const totals = usage.reduce((sum, row) => row ? {
    requests: sum.requests + row.totalRequests, tokens: sum.tokens + row.totalTokens, cost: sum.cost + row.totalCost,
    unknownTokens: sum.unknownTokens + row.unknownTokensRequests,
    unknownCost: sum.unknownCost + row.unknownCostRequests,
    unavailable: sum.unavailable || row.usageUnavailable,
  } : sum, { requests: 0, tokens: 0, cost: 0, unknownTokens: 0, unknownCost: 0, unavailable: false });
  const figure = (label: string, value: string, title: string, unknown = 0) => {
    if (totals.unavailable || (unknown > 0 && unknown === totals.requests)) return { label, value: t('未知') };
    return { label, value, title, note: unknown > 0 ? t(`另有 ${unknown} 次请求未知`) : undefined };
  };
  return (
    <section aria-label="用量汇总" className="cb-pane mb-4 flex flex-wrap items-center justify-between gap-4 p-5">
      <CorbelSegmented<TrendRange>
        label="时间范围"
        fit
        value={range}
        onChange={onRangeChange}
        items={[{ id: '24h', label: '24 小时' }, { id: '7d', label: '7 天' }, { id: 'all', label: '全部' }]}
      />
      {resource.error || !resource.data || missing ? (
        <ResourceFeedback
          loading={resource.loading}
          error={resource.error ?? (missing ? new Error('部分密钥缺少用量记录，请刷新后重试') : null)}
          retry={() => void resource.reload()}
        />
      ) : (
        <SpecFigures items={[
          { label: '密钥', value: formatInteger(ids.length) },
          figure('请求', formatCompactNumber(totals.requests), formatInteger(totals.requests)),
          figure('Token', formatCompactNumber(totals.tokens), formatInteger(totals.tokens), totals.unknownTokens),
          figure('费用', formatUsd(totals.cost, { compact: true }), formatUsd(totals.cost, { exact: true }), totals.unknownCost),
        ]} />
      )}
    </section>
  );
}
