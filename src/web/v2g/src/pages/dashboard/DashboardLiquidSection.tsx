import { useSidebar } from '@/components/ui/sidebar';
import { compactHierarchyLabel } from './chartLayout';
import { formatDurationMs, formatDateTimeMinuteLocal } from '../../../../domain/displayFormat';
import { formatMessage, useI18n } from '../../../../i18n';
import { INSIGHT_SPECTRUM_SCALE } from '../../../../../shared/routingInsights';
import { useMemo, useState } from 'react';
import { AreaChart } from '@/components/liquid-charts/liquid/charts/area';
import { BarChart } from '@/components/liquid-charts/liquid/charts/bar';
import { CalendarHeatmap } from '@/components/liquid-charts/liquid/charts/cells';
import { Histogram } from '@/components/liquid-charts/liquid/charts/distribution';
import {
  CirclePack,
  Sunburst,
  Treemap,
} from '@/components/liquid-charts/liquid/charts/hierarchy';
import { LineChart } from '@/components/liquid-charts/liquid/charts/line';
import { Radar } from '@/components/liquid-charts/liquid/charts/radial';
import {
  RequestSpectrum,
  type LatencyScale,
} from '@/components/liquid-charts/liquid/charts/signal';
import { usePageTheme } from '@/components/liquid-charts/liquid/core/page-theme';
import {
  CorbelInfoDot,
  CorbelLand,
  CorbelSegmented,
} from '@/components/ui/corbel-dashboard';
import {
  formatCompactNumber,
  formatCompactUsd,
  type DashboardChannelScope,
  type LiquidDashboardData,
} from './dashboardPresentation';
import {
  CORBEL_LIQUID_PALETTES,
  buildLiquidChartConfig,
  useCorbelPalette,
} from '@/state/theme';

const HIERARCHY_MODES: readonly {
  id: 'treemap' | 'sunburst' | 'pack';
  label: string;
}[] = [
  { id: 'treemap', label: '树图' },
  { id: 'sunburst', label: '旭日图' },
  { id: 'pack', label: '气泡包' },
];

const HIERARCHY_METRICS: readonly { id: 'spend' | 'calls'; label: string }[] = [
  { id: 'spend', label: '消耗 $' },
  { id: 'calls', label: '调用量' },
];

const CALENDAR_METRICS: readonly { id: 'spend' | 'tokens'; label: string }[] = [
  { id: 'spend', label: '金额消耗 $' },
  { id: 'tokens', label: 'Token 用量' },
];

const TREND_MODES: readonly { id: 'area' | 'line'; label: string }[] = [
  { id: 'area', label: '液态面积' },
  { id: 'line', label: '光迹折线' },
];

const TREND_METRICS: readonly { id: 'spend' | 'calls'; label: string }[] = [
  { id: 'spend', label: '消耗 $' },
  { id: 'calls', label: '调用量' },
];

const LATENCY_MODES: readonly { id: 'spectrum' | 'histogram'; label: string }[] =
  [
    { id: 'spectrum', label: '延迟光谱' },
    { id: 'histogram', label: '耗时直方图' },
  ];

const RANK_VIEWS: readonly { id: 'models' | 'platforms'; label: string }[] = [
  { id: 'models', label: '热门模型' },
  { id: 'platforms', label: '平台吞吐' },
];

const RANK_METRICS: readonly { id: 'spend' | 'calls'; label: string }[] = [
  { id: 'spend', label: '消耗 $' },
  { id: 'calls', label: '调用量' },
];

const SPECTRUM_SCALE: LatencyScale = INSIGHT_SPECTRUM_SCALE;

const formatLatencyMs = formatDurationMs;

export function DashboardLiquidSection({
  data,
  scope,
}: {
  data: LiquidDashboardData;
  scope: DashboardChannelScope;
}) {
  const { t } = useI18n();
  const { isNarrow } = useSidebar();
  const palette = useCorbelPalette();
  const chartTheme = usePageTheme();
  const [hierarchyMode, setHierarchyMode] = useState<
    'treemap' | 'sunburst' | 'pack'
  >('treemap');
  const [hierarchyMetric, setHierarchyMetric] = useState<'spend' | 'calls'>(
    'spend',
  );
  const [calendarMetric, setCalendarMetric] = useState<'spend' | 'tokens'>(
    'spend',
  );
  const [trendMode, setTrendMode] = useState<'area' | 'line'>('area');
  const [trendMetric, setTrendMetric] = useState<'spend' | 'calls'>('spend');
  const [latencyMode, setLatencyMode] = useState<'spectrum' | 'histogram'>(
    'spectrum',
  );
  const [rankView, setRankView] = useState<'models' | 'platforms'>('models');
  const [rankMetric, setRankMetric] = useState<'spend' | 'calls'>('spend');

  const hierarchyTree = useMemo(
    () => (hierarchyMetric === 'spend'
      ? data.dailyModelHierarchy.spendTree
      : data.dailyModelHierarchy.callsTree).map((group) => ({
        ...group,
        translate: true,
        children: group.children.map((model) => ({
          ...model,
          translate: model.name === '未知模型',
        })),
      })),
    [data.dailyModelHierarchy, hierarchyMetric],
  );

  const hierarchyConfig = useMemo(
    () =>
      buildLiquidChartConfig(
        palette,
        hierarchyTree.map((g, idx) => ({
          key: g.key,
          label: compactHierarchyLabel(g.name, isNarrow, t),
          colorIndex: idx,
        })),
      ),
    [palette, hierarchyTree, isNarrow, t],
  );

  const calendarDayMap = useMemo(
    () => new Map(data.usageCalendar.days.map((d) => [d.date, d])),
    [data.usageCalendar.days],
  );

  const calendarRows = useMemo(
    () =>
      data.usageCalendar.days.map((d) => ({
        date: d.date,
        value: calendarMetric === 'spend' ? d.spend : d.tokens,
      })),
    [data.usageCalendar.days, calendarMetric],
  );

  const calendarConfig = useMemo(
    () =>
      buildLiquidChartConfig(palette, [
        {
          key: calendarMetric,
          label: calendarMetric === 'spend' ? '当日消耗 ($)' : '当日 Token',
          colorIndex: calendarMetric === 'spend' ? 0 : 1,
        },
      ]),
    [palette, calendarMetric],
  );

  const trendSeriesKeys = useMemo(
    () => data.providerTrend.series.map((s) => s.key),
    [data.providerTrend.series],
  );

  const trendConfig = useMemo(
    () =>
      buildLiquidChartConfig(
        palette,
        data.providerTrend.series.map((s, idx) => ({
          key: s.key,
          label: s.label,
          colorIndex: idx,
        })),
      ),
    [palette, data.providerTrend.series],
  );

  const histConfig = useMemo(
    () =>
      buildLiquidChartConfig(palette, [
        { key: 'recent', label: '近 24h 正常响应', colorIndex: 0 },
        { key: 'prev', label: '前 24h 对比', colorIndex: 2 },
      ]),
    [palette],
  );

  const modelBarConfig = useMemo(
    () =>
      buildLiquidChartConfig(palette, [
        {
          key: rankMetric,
          label: rankMetric === 'spend' ? '模型消耗 ($)' : '调用次数',
          colorIndex: 0,
        },
      ]),
    [palette, rankMetric],
  );

  const platformBarConfig = useMemo(
    () =>
      buildLiquidChartConfig(palette, [
        { key: 'inputK', label: '输入 Token (K)', colorIndex: 0 },
        { key: 'outputK', label: '输出 Token (K)', colorIndex: 1 },
      ]),
    [palette],
  );

  const spectrumBuckets = data.latencyAnalytics.spectrum;

  const trendRows =
    trendMetric === 'spend'
      ? data.providerTrend.spendRows
      : data.providerTrend.callRows;

  const paletteSwatches =
    chartTheme === 'dark'
      ? CORBEL_LIQUID_PALETTES[palette].dark
      : CORBEL_LIQUID_PALETTES[palette].light;

  return (
    <>
      {/* 4A. 左：Liquid Hierarchy（Treemap / Sunburst / CirclePack）· 当日模型消耗占比 */}
      <CorbelLand
        index={5}
        label="当日模型消耗层级占比"
        className="cb-pane col-span-12 p-5 max-sm:p-4 @[1100px]:col-span-7"
      >
        <header className="mb-3 flex min-h-8 flex-wrap items-center gap-x-2.5 gap-y-2">
          <div className="min-w-0">
            <h2 className="flex items-center gap-1.5 text-base font-semibold">
              当日模型消耗占比
              <CorbelInfoDot text="使用 Liquid Hierarchy（树图 / 旭日图 / 气泡包）按「厂商 → 模型」展示近 24h 消耗与调用层级结构，点击任意厂商液槽或扇区可钻取内部模型明细。" />
            </h2>
            <p className="cb-faint mt-0.5 text-xs">
              {data.dailyModelHierarchy.windowLabel} · 合计{' '}
              {hierarchyMetric === 'spend'
                ? formatCompactUsd(data.dailyModelHierarchy.totalSpend)
                : `${data.dailyModelHierarchy.totalCalls.toLocaleString('en-US')} 次调用`}
              {' · 点击厂商可下钻'}
            </p>
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            <CorbelSegmented
              small
              label="层级图表切换"
              items={HIERARCHY_MODES}
              value={hierarchyMode}
              onChange={setHierarchyMode}
            />
            <CorbelSegmented
              small
              label="层级统计口径"
              items={HIERARCHY_METRICS}
              value={hierarchyMetric}
              onChange={setHierarchyMetric}
            />
          </div>
        </header>

        {hierarchyMode === 'treemap' ? (
          <Treemap
            key={`treemap-${scope}-${hierarchyMetric}-${palette}`}
            data={hierarchyTree}
            config={hierarchyConfig}
            rootName="当日全部模型"
            material={isNarrow ? 'flat' : 'glass'}
            levels={isNarrow ? 1 : 2}
            labels="all"
            height={isNarrow ? 360 : 304}
            format={
              hierarchyMetric === 'spend'
                ? { kind: 'currency', decimals: 2 }
                : { kind: 'number', decimals: 0 }
            }
            empty={hierarchyTree.length === 0 ? '当日暂无模型消耗样本' : false}
            label="当日各厂商与模型消耗占比树图"
          />
        ) : hierarchyMode === 'sunburst' ? (
          <Sunburst
            key={`sunburst-${scope}-${hierarchyMetric}-${palette}`}
            data={hierarchyTree}
            config={hierarchyConfig}
            rootName="当日全部模型"
            height={304}
            heightMeaning="depth"
            viewSwitch
            list={false}
            format={
              hierarchyMetric === 'spend'
                ? { kind: 'currency', decimals: 2 }
                : { kind: 'number', decimals: 0 }
            }
            empty={hierarchyTree.length === 0 ? '当日暂无模型消耗样本' : false}
            label="当日各厂商与模型消耗占比旭日图"
          />
        ) : (
          <CirclePack
            key={`pack-${scope}-${hierarchyMetric}-${palette}`}
            data={hierarchyTree}
            config={hierarchyConfig}
            rootName="当日全部模型"
            height={304}
            format={
              hierarchyMetric === 'spend'
                ? { kind: 'currency', decimals: 2 }
                : { kind: 'number', decimals: 0 }
            }
            empty={hierarchyTree.length === 0 ? '当日暂无模型消耗样本' : false}
            label="当日各厂商与模型消耗占比气泡包"
          />
        )}
        {isNarrow && hierarchyMode === 'treemap' && hierarchyTree.length > 0 && (
          <ul aria-label={t('当日模型消耗占比')} className="mt-3 grid max-h-52 gap-2 overflow-y-auto pr-1 text-xs">
            {hierarchyTree.map((group) => <li key={group.key} className="flex items-start justify-between gap-3">
              <span title={t(group.name)} className="min-w-0 break-words">{t(group.name)}</span>
              <span className="shrink-0 tabular-nums">{hierarchyMetric === 'spend'
                ? formatCompactUsd(group.children.reduce((sum, model) => sum + model.value, 0))
                : formatCompactNumber(group.children.reduce((sum, model) => sum + model.value, 0))}</span>
            </li>)}
          </ul>
        )}
      </CorbelLand>

      {/* 4B. 右：Liquid Radar · 主流厂商五维能力对比 */}
      <CorbelLand
        index={6}
        label="厂商五维能力对比"
        className="cb-pane col-span-12 p-5 max-sm:p-4 @[1100px]:col-span-5"
      >
        <header className="mb-2 flex min-h-8 flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="flex items-center gap-1.5 text-base font-semibold">
              厂商多维画像
              <CorbelInfoDot text="基于真实代理日志计算的成功率、响应速度、调用热度、吞吐规模与性价比五维归一化评分（0–100 分）。" />
            </h2>
            <p className="cb-faint mt-0.5 text-xs">
              Top {data.providerRadar.series.length} 活跃厂商综合评测
            </p>
          </div>
        </header>

        <Radar
          key={`radar-${scope}-${palette}`}
          data={data.providerRadar.rows}
          axisKey="axis"
          series={trendSeriesKeys}
          config={trendConfig}
          domain={[0, 100]}
          grid="polygon"
          rings={4}
          legend
          height={304}
          format={{ kind: 'number', decimals: 0, unit: '分' }}
          empty={
            data.providerRadar.rows.length < 3 || trendSeriesKeys.length === 0
              ? '当前渠道暂无厂商对比样本'
              : false
          }
          label="主流厂商五维能力对比雷达图"
        />
      </CorbelLand>

      {/* 5. 全宽：Liquid CalendarHeatmap · 每日金额 / Token 用量日历 */}
      <CorbelLand
        index={7}
        label="每日用量日历"
        className="cb-pane col-span-12 p-5 max-sm:p-4"
      >
        <header className="mb-3 flex min-h-8 flex-wrap items-center gap-x-3 gap-y-2">
          <div className="min-w-0">
            <h2 className="flex items-center gap-1.5 text-base font-semibold">
              {calendarMetric === 'spend'
                ? '每日金额消耗日历'
                : '每日 Token 用量日历'}
              <CorbelInfoDot text="近 52 周使用持久化自然日投影，日志清理后仍可查询。缺少采集覆盖与指标缺值显示为缺失，不推算历史数据；支持 Shift 框选区间。" />
            </h2>
            <p className="cb-faint mt-0.5 text-xs">
              近 52 周累计{' '}
              {calendarMetric === 'spend'
                ? formatCompactUsd(data.usageCalendar.calendarSpend)
                : `${formatCompactNumber(data.usageCalendar.calendarTokens)} Tokens`}
              {' · '}{data.usageCalendar.sampledDays} 日有已知记录 · {data.usageCalendar.complete ? '投影已追平' : '投影正在追赶'}
            </p>
          </div>
          <div className="ml-auto">
            <CorbelSegmented
              small
              label="日历指标切换"
              items={CALENDAR_METRICS}
              value={calendarMetric}
              onChange={setCalendarMetric}
            />
          </div>
        </header>

        <div className="max-w-full overflow-x-auto">
        <CalendarHeatmap
          key={`cal-${scope}-${calendarMetric}-${palette}`}
          data={calendarRows}
          from={data.usageCalendar.days[0]?.date}
          to={data.usageCalendar.anchorDay}
          today={data.usageCalendar.anchorDay}
          config={calendarConfig}
          scale={{ kind: 'sequential', key: calendarMetric }}
          valueName={calendarMetric === 'spend' ? '当日消耗' : 'Token 用量'}
          format={
            calendarMetric === 'spend'
              ? { kind: 'currency', decimals: 2 }
              : { kind: 'compact', decimals: 1 }
          }
          maxCell={22}
          minCell={11}
          legend
          tooltipFoot={(date) => {
            const info = calendarDayMap.get(date);
            if (!info) return null;
            return `${info.calls === null ? '未知' : info.calls.toLocaleString('en-US')} 次调用 · ${info.complete ? '采集覆盖完整' : '部分覆盖或未采集'}`;
          }}
          empty="当前渠道暂无日历用量数据"
          label={
            calendarMetric === 'spend'
              ? '近 52 周每日金额消耗日历热力图'
              : '近 52 周每日 Token 用量日历热力图'
          }
        />
        </div>
      </CorbelLand>

      {/* 6A. 左：Liquid AreaChart / LineChart · 多日厂商消耗与调用趋势 */}
      <CorbelLand
        index={8}
        label="多日厂商消耗与调用趋势"
        className="cb-pane col-span-12 p-5 max-sm:p-4 @[1100px]:col-span-7"
      >
        <header className="mb-3 flex min-h-8 flex-wrap items-center gap-x-2.5 gap-y-2">
          <div className="min-w-0">
            <h2 className="flex items-center gap-1.5 text-base font-semibold">
              多日厂商趋势
              <CorbelInfoDot text="使用 Liquid Charts 液态面积图与光迹折线图展示滚动 48 小时主流模型厂商的消耗与调用量演变。" />
            </h2>
            <p className="cb-faint mt-0.5 text-xs">
              {data.providerTrend.windowLabel} · 合计{' '}
              {trendMetric === 'spend'
                ? formatCompactUsd(data.providerTrend.totalSpend)
                : `${data.providerTrend.totalCalls.toLocaleString('en-US')} 次`}
            </p>
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            <CorbelSegmented
              small
              label="趋势图表类型"
              items={TREND_MODES}
              value={trendMode}
              onChange={setTrendMode}
            />
            <CorbelSegmented
              small
              label="趋势指标"
              items={TREND_METRICS}
              value={trendMetric}
              onChange={setTrendMetric}
            />
          </div>
        </header>

        {data.providerTrend.series.length > 0 && trendMode === 'area' && (
          <div className="mb-2 flex flex-wrap items-center gap-x-3.5 gap-y-1 text-xs">
            {data.providerTrend.series.map((s, idx) => (
              <span key={s.key} className="cb-muted inline-flex items-center gap-1.5">
                <i
                  className="h-2 w-2 rounded-[2px]"
                  style={{
                    background:
                      paletteSwatches[idx % paletteSwatches.length],
                  }}
                />
                {s.label}
              </span>
            ))}
          </div>
        )}

        {trendMode === 'area' ? (
          <AreaChart
            key={`area-${scope}-${trendMetric}-${palette}`}
            data={trendRows}
            config={trendConfig}
            xKey="time"
            xTitle={(row) => String(row.fullTime ?? row.time)}
            series={trendSeriesKeys}
            stack="stacked"
            height={264}
            format={
              trendMetric === 'spend'
                ? { kind: 'currency', decimals: 2 }
                : { kind: 'number', decimals: 0, unit: '次' }
            }
            empty="当前渠道暂无趋势日志"
            label="多日主流厂商消耗与调用堆叠面积图"
          />
        ) : (
          <LineChart
            key={`line-${scope}-${trendMetric}-${palette}`}
            data={trendRows}
            config={trendConfig}
            xKey="time"
            xTitle={(row) => String(row.fullTime ?? row.time)}
            series={trendSeriesKeys}
            endLabels="auto"
            legend="auto"
            includeZero
            height={284}
            format={
              trendMetric === 'spend'
                ? { kind: 'currency', decimals: 2 }
                : { kind: 'number', decimals: 0, unit: '次' }
            }
            empty="当前渠道暂无趋势日志"
            label="多日主流厂商消耗与调用折线图"
          />
        )}
      </CorbelLand>

      {/* 6B. 右：Liquid BarChart · 热门模型排行 / 平台输入输出 Token 对比 */}
      <CorbelLand
        index={9}
        label="热门模型排行与平台吞吐"
        className="cb-pane col-span-12 p-5 max-sm:p-4 @[1100px]:col-span-5"
      >
        <header className="mb-3 flex min-h-8 flex-wrap items-center gap-x-2 gap-y-2">
          <div className="min-w-0">
            <h2 className="flex items-center gap-1.5 text-base font-semibold">
              {rankView === 'models' ? '热门模型排行' : '平台 Token 吞吐'}
              <CorbelInfoDot
                text={
                  rankView === 'models'
                    ? '按总消耗金额或调用次数排序展示 Top 7 活跃模型，使用 Liquid 横向排行柱图呈现。'
                    : '按上游接入平台堆叠对比输入 Token 与输出 Token（单位 K）。'
                }
              />
            </h2>
            <p className="cb-faint mt-0.5 text-xs">
              {rankView === 'models'
                ? formatMessage(rankMetric === 'spend' ? 'Top {count} 模型 · 按消耗金额降序' : 'Top {count} 模型 · 按调用次数降序', { count: data.modelRankRows.length }, t)
                : `Top ${data.platformTokenRows.length} 平台 · 输入 / 输出 Token (K)`}
            </p>
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            <CorbelSegmented
              small
              label="排行维度"
              items={RANK_VIEWS}
              value={rankView}
              onChange={setRankView}
            />
            {rankView === 'models' && (
              <CorbelSegmented
                small
                label="模型排序指标"
                items={RANK_METRICS}
                value={rankMetric}
                onChange={setRankMetric}
              />
            )}
          </div>
        </header>

        {rankView === 'models' ? (
          <BarChart
            key={`bar-models-${scope}-${rankMetric}-${palette}`}
            data={[...data.modelRankRows].filter((row) => Number.isFinite(row[rankMetric])).sort((left, right) => right[rankMetric] - left[rankMetric]).slice(0, 7)}
            categoryKey="model"
            categoryTitle={(row) => String(row.fullModel)}
            translateCategory={(row) => row.fullModel === '未知模型'}
            series={[rankMetric]}
            config={modelBarConfig}
            layout="horizontal"
            sort="descending"
            highlight="max"
            labels="all"
            height={284}
            format={
              rankMetric === 'spend'
                ? { kind: 'currency', decimals: 2 }
                : { kind: 'number', decimals: 0 }
            }
            empty="当前渠道暂无模型调用样本"
            label="热门模型消耗与调用排行柱图"
          />
        ) : (
          <BarChart
            key={`bar-platforms-${scope}-${palette}`}
            data={data.platformTokenRows.filter((row) => Number.isFinite(row.inputK) || Number.isFinite(row.outputK))}
            categoryKey="platform"
            series={['inputK', 'outputK']}
            config={platformBarConfig}
            layout="vertical"
            stack="stacked"
            height={284}
            format={{ kind: 'number', decimals: 1 }}
            tickFormat={(v) => (v > 0 ? `${Math.round(v)}K` : '0')}
            empty="当前渠道暂无平台吞吐样本"
            label="各上游平台输入输出 Token 堆叠柱图"
          />
        )}
      </CorbelLand>

      {/* 7. 全宽：Liquid RequestSpectrum / Histogram · 请求延迟光谱与耗时分布 */}
      <CorbelLand
        index={10}
        label="请求延迟光谱与耗时分布"
        className="cb-pane col-span-12 p-5 max-sm:p-4"
      >
        <header className="mb-3 flex min-h-8 flex-wrap items-center gap-x-2.5 gap-y-2">
          <div className="min-w-0">
            <h2 className="flex items-center gap-1.5 text-base font-semibold">
              请求延迟观测
              <CorbelInfoDot text="延迟光谱以对数纵轴呈现每个时间桶的最小/中位/最大耗时与超时异常；耗时直方图对比近 24h 与前 24h 正常请求分布。" />
            </h2>
            <p className="cb-faint mt-0.5 text-xs">
              P50 {formatLatencyMs(data.latencyAnalytics.p50Ms)} · P95{' '}
              {formatLatencyMs(data.latencyAnalytics.p95Ms)} · 确认超时{' '}
              {data.latencyAnalytics.timeoutCount} 次
            </p>
          </div>
          <div className="ml-auto">
            <CorbelSegmented
              small
              label="延迟视图切换"
              items={LATENCY_MODES}
              value={latencyMode}
              onChange={setLatencyMode}
            />
          </div>
        </header>

        {latencyMode === 'spectrum' ? (
          <RequestSpectrum
            key={`spectrum-${scope}`}
            data={spectrumBuckets}
            scale={SPECTRUM_SCALE}
            target={data.latencyAnalytics.sloMs}
            targetLabel="SLO"
            height={264}
            unit={{ one: '次请求', many: '次请求' }}
            errorUnit={{ one: '次异常', many: '次异常' }}
            formatTime={(bucket) => formatDateTimeMinuteLocal(new Date(bucket.start).toISOString())}
            empty="当前渠道暂无请求延迟样本"
            label="全时段请求延迟光谱图"
          />
        ) : (
          <Histogram
            key={`hist-${scope}-${palette}`}
            data={data.latencyAnalytics.okLatenciesRecent}
            compare={
              data.latencyAnalytics.okLatenciesPrev.length > 0
                ? data.latencyAnalytics.okLatenciesPrev
                : undefined
            }
            config={histConfig}
            series="recent"
            compareKey="prev"
            bins={16}
            limit={{
              value: data.latencyAnalytics.histLimitMs,
              label: '4.5s 警戒',
            }}
            references={[
              { stat: 'median', label: '中位数' },
              { quantile: 0.9, label: 'P90' },
            ]}
            unit={{ one: '次', many: '次' }}
            format={{ kind: 'number', decimals: 0, unit: 'ms' }}
            height={264}
            empty="近 24h 暂无正常耗时样本"
            label="正常请求耗时分布直方图"
          />
        )}
      </CorbelLand>
    </>
  );
}
