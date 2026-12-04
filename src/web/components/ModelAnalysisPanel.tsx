import { useEffect, useMemo, useState } from 'react';
import { VChart } from '@visactor/react-vchart';
import { InlineBrandIcon } from './BrandIcon.js';
import { formatCompactTokenMetric } from '../numberFormat.js';
import { useThemeLabelColor } from './useThemeLabelColor.js';
import { tr } from '../i18n.js';

type TabKey = 'spend' | 'trend' | 'calls' | 'rank';
const RANKING_PAGE_SIZE = 10;

interface SpendDistributionItem { model: string; spend: number; calls: number; }
interface SpendTrendItem { day: string; spend: number; }
interface CallsDistributionItem { model: string; calls: number; share: number; }
interface CallRankingItem { model: string; calls: number; successRate: number; avgLatencyMs: number; spend: number; tokens: number; }

interface ModelAnalysisData {
  window?: { start: string; end: string; days: number };
  totals?: { spend?: number; calls?: number; tokens?: number };
  spendDistribution?: SpendDistributionItem[];
  spendTrend?: SpendTrendItem[];
  callsDistribution?: CallsDistributionItem[];
  callRanking?: CallRankingItem[];
}

interface ModelAnalysisPanelProps {
  data?: ModelAnalysisData | null;
}

const tabs: Array<{ key: TabKey; label: string; icon: string }> = [
  { key: 'spend', label: '消耗分布', icon: '💰' },
  { key: 'trend', label: '消耗趋势', icon: '📈' },
  { key: 'calls', label: '调用分布', icon: '🔄' },
  { key: 'rank', label: '排行榜', icon: '🏆' },
];

function toSafeNumber(value: unknown): number {
  if (typeof value !== 'number' || Number.isNaN(value) || !Number.isFinite(value)) return 0;
  return value;
}

function formatCurrency(value: number): string {
  const n = toSafeNumber(value);
  if (n >= 1000) return `$${n.toFixed(2)}`;
  if (n >= 1) return `$${n.toFixed(3)}`;
  return `$${n.toFixed(6)}`;
}

function formatPercent(value: number): string {
  return `${toSafeNumber(value).toFixed(1)}%`;
}

function EmptyBlock() {
  return (
    <div className="empty-state" style={{ padding: 28 }}>
      <div className="empty-state-title">暂无模型调用数据</div>
      <div className="empty-state-desc">等待代理流量进入后会自动生成统计图表</div>
    </div>
  );
}

export default function ModelAnalysisPanel({ data }: ModelAnalysisPanelProps) {
  const [activeTab, setActiveTab] = useState<TabKey>('spend');
  const [rankingPage, setRankingPage] = useState(1);
  const labelColor = useThemeLabelColor();

  const totals = {
    spend: toSafeNumber(data?.totals?.spend),
    calls: toSafeNumber(data?.totals?.calls),
    tokens: toSafeNumber(data?.totals?.tokens),
  };

  const spendDistribution = (data?.spendDistribution || []).slice(0, 10);
  const spendTrend = data?.spendTrend || [];
  const callsDistribution = (data?.callsDistribution || []).slice(0, 10);
  const callRanking = data?.callRanking || [];
  const totalRankingPages = Math.max(1, Math.ceil(callRanking.length / RANKING_PAGE_SIZE));
  const currentRankingPage = Math.min(rankingPage, totalRankingPages);
  const rankingOffset = (currentRankingPage - 1) * RANKING_PAGE_SIZE;
  const pagedRanking = callRanking.slice(rankingOffset, rankingOffset + RANKING_PAGE_SIZE);
  useEffect(() => { setRankingPage(1); }, [data?.window?.start, data?.window?.end]);

  const hasData = totals.calls > 0
    || spendDistribution.length > 0
    || spendTrend.some((item) => toSafeNumber(item.spend) > 0);

  const spendBarSpec = useMemo(() => ({
    type: 'bar' as const,
    data: [{ id: 'data', values: spendDistribution.map(d => ({ model: d.model.length > 25 ? d.model.slice(0, 25) + '...' : d.model, value: toSafeNumber(d.spend) })).reverse() }],
    xField: 'value', yField: 'model', direction: 'horizontal' as const,
    bar: { style: { cornerRadius: [0, 6, 6, 0], fill: { gradient: 'linear' as const, x0: 0, y0: 0, x1: 1, y1: 0, stops: [{ offset: 0, color: '#4f46e5' }, { offset: 1, color: '#818cf8' }] } } },
    label: { visible: true, position: 'right', formatter: '{value}', style: { fontSize: 11, fill: labelColor, stroke: 'transparent' } },
    axes: [{ orient: 'left', label: { style: { fontSize: 11, fill: labelColor } } }, { orient: 'bottom', visible: false }],
    animation: true, background: 'transparent',
  }), [spendDistribution, labelColor]);

  const trendSpec = useMemo(() => ({
    type: 'area' as const,
    data: [{ id: 'data', values: spendTrend.map(d => ({ day: d.day, spend: toSafeNumber(d.spend) })) }],
    xField: 'day', yField: 'spend',
    line: { style: { lineWidth: 2.5, curveType: 'monotone' as const, stroke: '#4f46e5' } },
    area: { style: { fill: { gradient: 'linear' as const, x0: 0, y0: 0, x1: 0, y1: 1, stops: [{ offset: 0, color: 'rgba(79,70,229,0.25)' }, { offset: 1, color: 'rgba(79,70,229,0.02)' }] }, curveType: 'monotone' as const } },
    point: { visible: true, style: { size: 7, fill: '#4f46e5', stroke: '#fff', lineWidth: 2 } },
    axes: [{ orient: 'bottom' as const, label: { style: { fontSize: 11, fill: labelColor } } }, { orient: 'left' as const, label: { style: { fontSize: 11, fill: labelColor } } }],
    tooltip: { mark: { content: [{ key: () => '消耗', value: (datum: any) => formatCurrency(datum?.spend ?? 0) }] } },
    animation: true, background: 'transparent',
  }), [spendTrend, labelColor]);

  const callsPieSpec = useMemo(() => ({
    type: 'pie' as const,
    data: [{ id: 'data', values: callsDistribution.map(d => ({ model: d.model, calls: toSafeNumber(d.calls) })) }],
    valueField: 'calls', categoryField: 'model',
    outerRadius: 0.8, innerRadius: 0.55,
    pie: { style: { cornerRadius: 4, padAngle: 0.02 } },
    label: { visible: true, position: 'outside', formatter: '{_percent_}%', style: { fill: labelColor } },
    legends: { visible: false },
    animation: true,
    color: ['#4f46e5', '#06b6d4', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6', '#ec4899', '#14b8a6'],
    background: 'transparent',
  }), [callsDistribution, labelColor]);

  if (!hasData) return <EmptyBlock />;

  return (
    <div className="model-analysis-panel">
      {data?.window && (
        <div style={{ marginBottom: 12, fontSize: 12, color: 'var(--color-text-muted)' }}>
          {tr('统计范围')}：{data.window.start} — {data.window.end}
        </div>
      )}
      {/* Summary Cards */}
      <div className="model-analysis-summary">
        <div className="stat-summary-card stat-summary-purple">
          <div className="stat-summary-card-label">总消耗</div>
          <div className="stat-summary-card-value">{formatCurrency(totals.spend)}</div>
        </div>
        <div className="stat-summary-card stat-summary-blue">
          <div className="stat-summary-card-label">总调用</div>
          <div className="stat-summary-card-value">{Math.round(totals.calls).toLocaleString()}</div>
        </div>
        <div className="stat-summary-card stat-summary-green">
          <div className="stat-summary-card-label">总 Tokens</div>
          <div className="stat-summary-card-value">{formatCompactTokenMetric(totals.tokens)}</div>
        </div>
      </div>

      {/* Pill Tabs */}
      <div style={{ marginBottom: 16 }}>
        <div className="pill-tabs">
          {tabs.map(tab => (
            <button
              key={tab.key}
              className={`pill-tab ${activeTab === tab.key ? 'active' : ''}`}
              onClick={() => setActiveTab(tab.key)}
            >
              {tab.icon} {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Chart Content */}
      {activeTab === 'spend' && (
        <div>
          <div style={{ height: 300 }}>
            <VChart spec={spendBarSpec} />
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px 14px', marginTop: 10, padding: '0 4px' }}>
            {spendDistribution.map(d => (
              <span key={d.model} style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 11, color: 'var(--color-text-secondary)' }}>
                <InlineBrandIcon model={d.model} size={13} />
                <span style={{ maxWidth: 150, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{d.model}</span>
                <span style={{ fontVariantNumeric: 'tabular-nums', fontWeight: 600, color: 'var(--color-text-primary)' }}>{formatCurrency(d.spend)}</span>
              </span>
            ))}
          </div>
        </div>
      )}

      {activeTab === 'trend' && (
        <div style={{ height: 300 }}>
          <VChart spec={trendSpec} />
        </div>
      )}

      {activeTab === 'calls' && (
        <div>
          <div style={{ height: 300 }}>
            <VChart spec={callsPieSpec} />
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px 14px', marginTop: 10, padding: '0 4px' }}>
            {callsDistribution.map((d, idx) => {
              const pieColors = ['#4f46e5', '#06b6d4', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6', '#ec4899', '#14b8a6'];
              return (
                <span key={d.model} style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 11, color: 'var(--color-text-secondary)' }}>
                  <span style={{ width: 8, height: 8, borderRadius: 2, background: pieColors[idx % pieColors.length], flexShrink: 0 }} />
                  <InlineBrandIcon model={d.model} size={13} />
                  <span style={{ maxWidth: 150, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{d.model}</span>
                  <span style={{ fontVariantNumeric: 'tabular-nums', fontWeight: 600, color: 'var(--color-text-primary)' }}>{d.calls}</span>
                </span>
              );
            })}
          </div>
        </div>
      )}

      {activeTab === 'rank' && (
        <div>
        <div className="model-analysis-ranking" style={{ overflowX: 'auto', border: '1px solid var(--color-border-light)', borderRadius: 'var(--radius-md)' }}>
          <table className="data-table" style={{ width: '100%' }}>
            <caption style={{ padding: 8, textAlign: 'left', fontSize: 12, color: 'var(--color-text-muted)' }}>
              {tr('全部模型按调用次数排序，每页 10 项')}
            </caption>
            <thead>
              <tr>
                <th style={{ width: 36, textAlign: 'center' }}>#</th>
                <th>模型</th>
                <th style={{ textAlign: 'center' }}>调用</th>
                <th style={{ textAlign: 'right' }}>Tokens</th>
                <th style={{ textAlign: 'center' }}>成功率</th>
                <th style={{ textAlign: 'center' }}>平均延迟</th>
                <th style={{ textAlign: 'right' }}>消耗</th>
              </tr>
            </thead>
            <tbody>
              {pagedRanking.map((item, pageIndex) => {
                const index = rankingOffset + pageIndex;
                const latMs = item.avgLatencyMs;
                const latSec = latMs / 1000;
                // ≤15s green, 15-60s gradient green→yellow→red, >60s or failed → red
                let latColor: string;
                let latBg: string;
                if (latSec <= 15) {
                  // green gradient: 0s=#22c55e → 15s=blend towards yellow
                  const t = Math.min(latSec / 15, 1);
                  const r = Math.round(34 + t * (245 - 34));
                  const g = Math.round(197 + t * (158 - 197));
                  const b = Math.round(94 + t * (11 - 94));
                  latColor = `rgb(${r},${g},${b})`;
                  latBg = `rgba(${r},${g},${b},0.08)`;
                } else if (latSec <= 60) {
                  // yellow→red gradient: 15s=#f59e0b → 60s=#ef4444
                  const t = Math.min((latSec - 15) / 45, 1);
                  const r = Math.round(245 + t * (239 - 245));
                  const g = Math.round(158 + t * (68 - 158));
                  const b = Math.round(11 + t * (68 - 11));
                  latColor = `rgb(${r},${g},${b})`;
                  latBg = `rgba(${r},${g},${b},0.08)`;
                } else {
                  latColor = '#ef4444';
                  latBg = 'rgba(239,68,68,0.08)';
                }
                const latText = latMs >= 1000 ? `${(latMs / 1000).toFixed(latSec >= 60 ? 0 : 1)}s` : `${latMs}ms`;
                const rateColor = item.successRate >= 90 ? '#16a34a' : item.successRate >= 60 ? '#d97706' : '#dc2626';
                const rateBg = item.successRate >= 90 ? 'rgba(34,197,94,0.1)' : item.successRate >= 60 ? 'rgba(245,158,11,0.1)' : 'rgba(239,68,68,0.1)';

                return (
                  <tr key={item.model}>
                    <td style={{ textAlign: 'center', padding: '8px 4px' }}>
                      <span style={{
                        display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
                        width: 22, height: 22, borderRadius: 6, fontSize: 11, fontWeight: 700,
                        background: index < 3
                          ? ['linear-gradient(135deg,#fbbf24,#f59e0b)', 'linear-gradient(135deg,#94a3b8,#cbd5e1)', 'linear-gradient(135deg,#d97706,#fbbf24)'][index]
                          : 'var(--color-bg)',
                        color: index < 3 ? '#fff' : 'var(--color-text-muted)',
                      }}>
                        {index + 1}
                      </span>
                    </td>
                    <td>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                        <InlineBrandIcon model={item.model} size={14} />
                        <code style={{ fontSize: 12, fontWeight: 500 }}>{item.model}</code>
                      </span>
                    </td>
                    <td style={{ textAlign: 'center', fontWeight: 600, fontVariantNumeric: 'tabular-nums', fontSize: 13 }}>
                      {Math.round(item.calls).toLocaleString()}
                    </td>
                    <td style={{ textAlign: 'right', fontVariantNumeric: 'tabular-nums', fontSize: 13 }} title={Math.round(toSafeNumber(item.tokens)).toLocaleString()}>
                      {formatCompactTokenMetric(toSafeNumber(item.tokens))}
                    </td>
                    <td style={{ textAlign: 'center' }}>
                      <span style={{
                        padding: '2px 8px', borderRadius: 4, fontSize: 11, fontWeight: 600,
                        background: rateBg, color: rateColor,
                      }}>
                        {formatPercent(item.successRate)}
                      </span>
                    </td>
                    <td style={{ textAlign: 'center' }}>
                      <span style={{
                        fontVariantNumeric: 'tabular-nums', fontSize: 12, fontWeight: 600,
                        color: latColor, background: latBg,
                        padding: '2px 8px', borderRadius: 4,
                      }}>
                        {latText}
                      </span>
                    </td>
                    <td style={{ textAlign: 'right', fontVariantNumeric: 'tabular-nums', fontWeight: 500, fontSize: 13 }}>
                      {formatCurrency(item.spend)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {totalRankingPages > 1 && (
          <nav className="pagination" aria-label={tr('模型用量分页')}>
            <button
              type="button"
              className="pagination-btn"
              aria-label={tr('上一页')}
              disabled={currentRankingPage <= 1}
              onClick={() => setRankingPage(currentRankingPage - 1)}
            >
              ‹
            </button>
            <span aria-live="polite">{currentRankingPage} / {totalRankingPages}</span>
            <button
              type="button"
              className="pagination-btn"
              aria-label={tr('下一页')}
              disabled={currentRankingPage >= totalRankingPages}
              onClick={() => setRankingPage(currentRankingPage + 1)}
            >
              ›
            </button>
          </nav>
        )}
        </div>
      )}
    </div>
  );
}
