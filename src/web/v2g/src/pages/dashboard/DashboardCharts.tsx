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
import { Alluvial } from '@/components/liquid-charts/liquid/charts/relations';
import { DonutChart } from '@/components/liquid-charts/liquid/charts/ring';
import {
  RequestSpectrum,
  type LatencyScale,
} from '@/components/liquid-charts/liquid/charts/signal';
import type { ChartConfig } from '@/components/liquid-charts/liquid/core';
import { ChartWordsProvider, ENGLISH_CHART_WORDS, type ChartWords } from '@/components/liquid-charts/liquid/core/chart-words';
import { usePageTheme } from '@/components/liquid-charts/liquid/core/page-theme';
import { CorbelSegmented } from '@/components/ui/corbel-dashboard';
import { useSidebar } from '@/components/ui/sidebar';
import { CORBEL_LIQUID_PALETTES, buildLiquidChartConfig, useCorbelPalette } from '@/state/theme';
import { INSIGHT_SPECTRUM_SCALE } from '../../../../../shared/routingInsights';
import { formatDateTimeMinuteLocal, formatDurationMs, formatUsd } from '../../../../domain/displayFormat';
import { useI18n } from '../../../../i18n';
import { platformLabel } from '../management/siteSetup';
import { ChartCard, CardTotal } from './ChartCard';
import { compactAlluvialStages, compactHierarchyLabel } from './chartLayout';
import {
  formatCompactNumber,
  formatCompactUsd,
  formatTimeSpan,
  spendDecimals,
  type DashboardChannelScope,
  type DashboardProjection,
} from './dashboardPresentation';
import {
  AvailabilityCard,
  SiteTrendCard,
  useDashboardHistory,
  type WeeklyModel,
} from './DashboardHistory';

type SpendOrCalls = 'spend' | 'calls';

const METRICS: readonly { id: SpendOrCalls; label: string }[] = [
  { id: 'spend', label: '消耗' },
  { id: 'calls', label: '调用' },
];
const DONUT_MODES: readonly { id: 'provider' | 'site' | 'model'; label: string }[] = [
  { id: 'provider', label: '厂商' },
  { id: 'site', label: '站点' },
  { id: 'model', label: '模型' },
];
const HIERARCHY_MODES: readonly { id: 'treemap' | 'sunburst' | 'pack'; label: string }[] = [
  { id: 'treemap', label: '树图' },
  { id: 'sunburst', label: '旭日图' },
  { id: 'pack', label: '气泡图' },
];
const CALENDAR_METRICS: readonly { id: 'spend' | 'tokens'; label: string }[] = [
  { id: 'spend', label: '消耗' },
  { id: 'tokens', label: 'Token' },
];
const TREND_MODES: readonly { id: 'area' | 'line'; label: string }[] = [
  { id: 'area', label: '面积' },
  { id: 'line', label: '折线' },
];
const LATENCY_MODES: readonly { id: 'spectrum' | 'histogram'; label: string }[] = [
  { id: 'spectrum', label: '时间线' },
  { id: 'histogram', label: '分布' },
];
type RankView = 'models' | 'week' | 'platforms';
const RANK_VIEWS: readonly { id: RankView; label: string }[] = [
  { id: 'models', label: '24h' },
  { id: 'week', label: '7 天' },
  { id: 'platforms', label: '平台 Token' },
];

const SPECTRUM_SCALE: LatencyScale = INSIGHT_SPECTRUM_SCALE;
const COUNT_FORMAT = { kind: 'number', decimals: 0 } as const;
const HALF = '@[1100px]:col-span-6';

const spendFormat = (values: Iterable<number>) =>
  ({ kind: 'currency', decimals: spendDecimals(values) }) as const;
const leafValues = (tree: readonly { children: readonly { value: number }[] }[]) =>
  tree.flatMap((group) => group.children.map((model) => model.value));

/** 图表把数量和单位拼成一段文字，单位要按语言给出单复数。 */
const UNITS = {
  zh: {
    request: { one: '请求', many: '请求' },
    error: { one: '异常', many: '异常' },
    call: { one: '次', many: '次' },
  },
  en: {
    request: { one: 'request', many: 'requests' },
    error: { one: 'error', many: 'errors' },
    call: { one: 'call', many: 'calls' },
  },
};

/** 仪表盘默认收起的图表，展开后才加载。 */
const CHART_WORDS: ChartWords = {
  total: '合计',
  value: '数值',
  share: '占比',
  moved: '流量',
  median: 'P50',
  p95: 'P95',
  p99: 'P99',
  part: '名称',
  time: '时间',
  range: '区间',
  start: '来源',
  end: '去向',
  ofParent: '占上级',
  ofTotal: '占总量',
  of: (name) => `占 ${name}`,
  stayedFrom: (stage) => `与${stage}相同`,
  atOrUnder: (_unit, value) => `不超过 ${value}`,
  over: (limit) => `超过${limit}`,
};

export function DashboardCharts({ projection, scope }: {
  projection: DashboardProjection;
  scope: DashboardChannelScope;
}) {
  const { language } = useI18n();
  // 站点可用性、站点趋势和 7 天排行只有全部渠道的统计。
  const all = scope === 'all';
  const history = useDashboardHistory(all);
  return (
    <ChartWordsProvider value={language === 'en' ? ENGLISH_CHART_WORDS : CHART_WORDS}>
      <FlowCard flows={projection.liquid.alluvialFlows} scope={scope} />
      <ShareCard corbel={projection.corbel} scope={scope} />
      <TodayModelsCard hierarchy={projection.liquid.dailyModelHierarchy} scope={scope} />
      <ProviderRadarCard radar={projection.liquid.providerRadar} scope={scope} />
      <CalendarCard calendar={projection.liquid.usageCalendar} scope={scope} />
      <ProviderTrendCard trend={projection.liquid.providerTrend} scope={scope} />
      <RankCard
        models={projection.liquid.modelRankRows}
        week={all ? (history.data?.modelAnalysis.callRanking ?? null) : null}
        platforms={projection.liquid.platformTokenRows}
        scope={scope}
      />
      <LatencyCard latency={projection.liquid.latencyAnalytics} scope={scope} />
      {all && <AvailabilityCard index={8} history={history} />}
      {all && <SiteTrendCard index={9} />}
    </ChartWordsProvider>
  );
}

type Liquid = DashboardProjection['liquid'];
type Corbel = DashboardProjection['corbel'];
type Scope = DashboardChannelScope;

const OUTCOME_COLOURS: Record<string, { light: string[]; dark: string[] }> = {
  成功: { light: ['#22735c'], dark: ['#34d399'] },
  失败: { light: ['#c2410c'], dark: ['#fb7185'] },
  重试: { light: ['#b45309'], dark: ['#fbbf24'] },
  客户端断开: { light: ['#636360'], dark: ['#94a3b8'] },
};

function FlowCard({ flows, scope }: { flows: Liquid['alluvialFlows']; scope: Scope }) {
  const { t } = useI18n();
  const { isNarrow } = useSidebar();
  const palette = useCorbelPalette();
  const [metric, setMetric] = useState<SpendOrCalls>('calls');
  const flow = metric === 'calls' ? flows.outcome : flows.spend;
  const platformStage = metric === 'calls' ? 0 : 1;
  const config = useMemo<ChartConfig>(() => {
    const colours = CORBEL_LIQUID_PALETTES[palette];
    const used = [0, 0, 0];
    return Object.fromEntries(flow.nodes.map((node) => {
      const outcome = metric === 'calls' && node.stage === 2 ? OUTCOME_COLOURS[node.name] : undefined;
      if (outcome) return [node.key, { label: t(node.name), colors: outcome }];
      const index = used[node.stage]!++;
      return [node.key, {
        // 站点名带 #编号，只用来区分同名站点。
        label: node.stage === platformStage ? platformLabel(node.name) : node.name.replace(/ #\d+$/, ''),
        translate: metric === 'calls' || node.stage < 2 || ['其他', '历史站点未知'].includes(node.name),
        colors: {
          light: [colours.light[index % colours.light.length]!],
          dark: [colours.dark[index % colours.dark.length]!],
        },
      }];
    }));
  }, [flow.nodes, metric, palette, platformStage, t]);
  return (
    <ChartCard
      index={0}
      title="流量去向"
      className={HALF}
      controls={<CorbelSegmented small label="流量去向指标" items={METRICS} value={metric} onChange={setMetric} />}
    >
      <Alluvial
        key={`alluvial-${scope}-${metric}-${palette}`}
        stages={compactAlluvialStages(flow.stages, isNarrow, t)}
        paths={flow.paths}
        categories={flow.categories}
        config={config}
        colourBy={metric === 'calls' ? 'outcome' : 'start'}
        labels="ends"
        height={300}
        nodeWidth={10}
        nodePadding={14}
        format={metric === 'calls' ? COUNT_FORMAT : spendFormat(flow.paths.map((path) => path.value))}
        empty={flow.paths.length === 0 ? '暂无数据' : false}
        label={metric === 'calls' ? '各平台、厂商的调用结果' : '各厂商、平台、站点的消耗'}
      />
    </ChartCard>
  );
}

function ShareCard({ corbel, scope }: { corbel: Corbel; scope: Scope }) {
  const palette = useCorbelPalette();
  const [mode, setMode] = useState<'provider' | 'site' | 'model'>('provider');
  const parts = mode === 'site' ? corbel.siteBalanceParts : mode === 'model' ? corbel.topModelParts : corbel.modelShareParts;
  const config = useMemo(
    () => buildLiquidChartConfig(palette, parts.map((part, index) => ({
      key: `${mode}${index}`,
      label: part.label,
      translate: mode === 'provider' || ['其他', '未知厂商', '未知模型', '历史站点未知'].includes(part.label),
      colorIndex: index,
    }))),
    [palette, parts, mode],
  );
  return (
    <ChartCard
      index={1}
      title={mode === 'site' ? '余额占比' : '调用占比'}
      className={HALF}
      controls={<CorbelSegmented small label="占比维度" items={DONUT_MODES} value={mode} onChange={setMode} />}
    >
      <DonutChart
        key={`donut-${scope}-${mode}-${palette}`}
        data={parts.map((part, index) => ({ key: `${mode}${index}`, value: part.value }))}
        config={config}
        centre="total"
        centreLabel={mode === 'site' ? '总余额' : '调用'}
        format={mode === 'site' ? { kind: 'currencyCompact', decimals: 1 } : COUNT_FORMAT}
        legend
        viewSwitch
        height={300}
        empty={parts.length === 0 ? '暂无数据' : false}
        label={mode === 'site' ? '各站点余额占比' : mode === 'model' ? '各模型调用占比' : '各厂商调用占比'}
      />
    </ChartCard>
  );
}

function TodayModelsCard({ hierarchy, scope }: { hierarchy: Liquid['dailyModelHierarchy']; scope: Scope }) {
  const { t } = useI18n();
  const { isNarrow } = useSidebar();
  const palette = useCorbelPalette();
  const [mode, setMode] = useState<'treemap' | 'sunburst' | 'pack'>('treemap');
  const [metric, setMetric] = useState<SpendOrCalls>('spend');
  const tree = useMemo(
    () => (metric === 'spend' ? hierarchy.spendTree : hierarchy.callsTree).map((group) => ({
      ...group,
      translate: true,
      children: group.children.map((model) => ({ ...model, translate: model.name === '未知模型' })),
    })),
    [hierarchy, metric],
  );
  const config = useMemo(
    () => buildLiquidChartConfig(palette, tree.map((group, index) => ({
      key: group.key,
      label: compactHierarchyLabel(group.name, isNarrow, t),
      colorIndex: index,
    }))),
    [palette, tree, isNarrow, t],
  );
  const shared = {
    data: tree,
    config,
    rootName: '今日全部模型',
    format: metric === 'spend' ? spendFormat(leafValues(tree)) : COUNT_FORMAT,
    empty: tree.length === 0 ? '今天还没有数据' : false,
    label: metric === 'spend' ? '今日各模型消耗' : '今日各模型调用次数',
  };
  const chartKey = `${mode}-${scope}-${metric}-${palette}`;
  return (
    <ChartCard
      index={2}
      title="今日模型"
      className={HALF}
      controls={
        <>
          <CardTotal metric={metric} value={metric === 'spend' ? hierarchy.totalSpend : hierarchy.totalCalls} />
          <CorbelSegmented small label="今日模型图表" items={HIERARCHY_MODES} value={mode} onChange={setMode} />
          <CorbelSegmented small label="今日模型指标" items={METRICS} value={metric} onChange={setMetric} />
        </>
      }
    >
      {mode === 'treemap' ? (
        <Treemap
          key={chartKey}
          {...shared}
          material={isNarrow ? 'flat' : 'glass'}
          levels={isNarrow ? 1 : 2}
          labels="all"
          height={isNarrow ? 360 : 304}
        />
      ) : mode === 'sunburst' ? (
        <Sunburst key={chartKey} {...shared} height={304} heightMeaning="depth" viewSwitch list={false} />
      ) : (
        <CirclePack key={chartKey} {...shared} height={304} />
      )}
      {isNarrow && mode === 'treemap' && tree.length > 0 && (
        <ul aria-label={t('今日模型')} className="mt-3 grid max-h-52 gap-2 overflow-y-auto pr-1 text-xs">
          {tree.map((group) => {
            const total = group.children.reduce((sum, model) => sum + model.value, 0);
            return (
              <li key={group.key} className="flex items-start justify-between gap-3">
                <span title={t(group.name)} className="min-w-0 break-words">{t(group.name)}</span>
                <span className="shrink-0 tabular-nums">
                  {metric === 'spend' ? formatCompactUsd(total) : formatCompactNumber(total)}
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </ChartCard>
  );
}

function ProviderRadarCard({ radar, scope }: { radar: Liquid['providerRadar']; scope: Scope }) {
  const palette = useCorbelPalette();
  const series = radar.series.map((entry) => entry.key);
  const config = useProviderConfig(radar.series);
  return (
    <ChartCard index={3} title="厂商对比" className={HALF}>
      <Radar
        key={`radar-${scope}-${palette}`}
        data={radar.rows}
        axisKey="axis"
        series={series}
        config={config}
        domain={[0, 100]}
        grid="polygon"
        rings={4}
        legend
        height={304}
        format={{ kind: 'number', decimals: 0, unit: '分' }}
        empty={radar.rows.length < 3 || series.length === 0 ? '暂无数据' : false}
        label="各厂商的成功率、速度、调用量、Token 和性价比评分"
      />
    </ChartCard>
  );
}

function useProviderConfig(series: Liquid['providerTrend']['series']) {
  const palette = useCorbelPalette();
  return useMemo(
    () => buildLiquidChartConfig(palette, series.map((entry, index) => ({
      key: entry.key,
      label: entry.label,
      colorIndex: index,
    }))),
    [palette, series],
  );
}

function CalendarCard({ calendar, scope }: { calendar: Liquid['usageCalendar']; scope: Scope }) {
  const { language } = useI18n();
  const palette = useCorbelPalette();
  const [metric, setMetric] = useState<'spend' | 'tokens'>('spend');
  const days = useMemo(() => new Map(calendar.days.map((day) => [day.date, day])), [calendar.days]);
  const config = useMemo(
    () => buildLiquidChartConfig(palette, [{
      key: metric,
      label: metric === 'spend' ? '消耗' : 'Token',
      colorIndex: metric === 'spend' ? 0 : 1,
    }]),
    [palette, metric],
  );
  return (
    <ChartCard
      index={4}
      title="每日用量"
      controls={
        <>
          <CardTotal metric={metric} value={calendar.days.reduce((sum, day) => sum + (day[metric] ?? 0), 0)} />
          <CorbelSegmented small label="每日用量指标" items={CALENDAR_METRICS} value={metric} onChange={setMetric} />
        </>
      }
    >
      <div className="max-w-full overflow-x-auto">
        <CalendarHeatmap
          key={`cal-${scope}-${metric}-${palette}`}
          locale={language === 'en' ? 'en-US' : 'zh-CN'}
          data={calendar.days.map((day) => ({ date: day.date, value: day[metric] }))}
          from={calendar.days[0]?.date}
          to={calendar.anchorDay}
          today={calendar.anchorDay}
          config={config}
          scale={{ kind: 'sequential', key: metric }}
          valueName={metric === 'spend' ? '消耗' : 'Token'}
          format={
            metric === 'spend'
              ? spendFormat(calendar.days.map((day) => day.spend ?? 0))
              : { kind: 'compact', decimals: 1 }
          }
          maxCell={22}
          minCell={11}
          legend
          tooltipFoot={(date) => {
            const day = days.get(date);
            const foot = [
              day?.calls == null ? '' : `${day.calls.toLocaleString('en-US')} 次调用`,
              day && !day.complete ? '数据不完整' : '',
            ].filter(Boolean);
            return foot.length > 0 ? foot.join('，') : null;
          }}
          empty="暂无数据"
          label={metric === 'spend' ? '近 52 周每日消耗' : '近 52 周每日 Token 用量'}
        />
      </div>
    </ChartCard>
  );
}

function ProviderTrendCard({ trend, scope }: { trend: Liquid['providerTrend']; scope: Scope }) {
  const palette = useCorbelPalette();
  const chartTheme = usePageTheme();
  const [mode, setMode] = useState<'area' | 'line'>('area');
  const [metric, setMetric] = useState<SpendOrCalls>('spend');
  const config = useProviderConfig(trend.series);
  const swatches = CORBEL_LIQUID_PALETTES[palette][chartTheme === 'dark' ? 'dark' : 'light'];
  const series = trend.series.map((entry) => entry.key);
  const rows = metric === 'spend' ? trend.spendRows : trend.callRows;
  // 堆叠后的高度是各厂商之和。
  const totals = rows.map((row) => series.reduce((sum, key) => sum + (Number(row[key]) || 0), 0));
  const decimals = spendDecimals(totals);
  const shared = {
    data: rows,
    config,
    xKey: 'time',
    xTitle: (row: (typeof rows)[number]) => formatTimeSpan(String(row.fullTime ?? row.time)),
    series,
    format: metric === 'spend'
      ? { kind: 'currency', decimals } as const
      : { kind: 'number', decimals: 0, unit: '次' } as const,
    // 图表自带的刻度最多保留三四位小数，更小的金额会变成一列 0。
    tickFormat: metric === 'spend' && decimals > 2 ? (value: number) => formatUsd(value) : undefined,
    empty: '暂无数据',
    label: metric === 'spend' ? '近 48 小时各厂商消耗' : '近 48 小时各厂商调用次数',
  };
  const chartKey = `${mode}-${scope}-${metric}-${palette}`;
  return (
    <ChartCard
      index={5}
      title="48h 厂商趋势"
      className={HALF}
      controls={
        <>
          <CardTotal metric={metric} value={totals.reduce((sum, value) => sum + value, 0)} />
          <CorbelSegmented small label="厂商趋势图表" items={TREND_MODES} value={mode} onChange={setMode} />
          <CorbelSegmented small label="厂商趋势指标" items={METRICS} value={metric} onChange={setMetric} />
        </>
      }
    >
      {mode === 'area' && series.length > 0 && (
        <div className="mb-2 flex flex-wrap items-center gap-x-3.5 gap-y-1 text-xs">
          {trend.series.map((entry, index) => (
            <span key={entry.key} className="cb-muted inline-flex items-center gap-1.5">
              <i className="size-2 rounded-[2px]" style={{ background: swatches[index % swatches.length] }} />
              {entry.label}
            </span>
          ))}
        </div>
      )}
      {mode === 'area' ? (
        <AreaChart key={chartKey} {...shared} stack="stacked" height={264} />
      ) : (
        <LineChart key={chartKey} {...shared} endLabels="auto" legend="auto" includeZero height={284} />
      )}
    </ChartCard>
  );
}

function RankCard({ models, week, platforms, scope }: {
  models: Liquid['modelRankRows'];
  /** 近 7 天的排行，没有读到时不显示这一项。 */
  week: readonly WeeklyModel[] | null;
  platforms: Liquid['platformTokenRows'];
  scope: Scope;
}) {
  const palette = useCorbelPalette();
  const [view, setView] = useState<RankView>('models');
  const [metric, setMetric] = useState<SpendOrCalls>('spend');
  const shown = view === 'week' && !week ? 'models' : view;
  const period = shown === 'week' ? '近 7 天' : '近 24 小时';
  const top = useMemo(
    () => (shown === 'week'
      ? (week ?? []).map((row) => ({
          id: row.model,
          model: row.model,
          fullModel: row.model,
          spend: row.spend,
          calls: row.calls,
        }))
      : models)
      .filter((row) => Number.isFinite(row[metric]))
      .sort((left, right) => right[metric] - left[metric])
      .slice(0, 7),
    [models, week, shown, metric],
  );
  const modelConfig = useMemo(
    () => buildLiquidChartConfig(palette, [{
      key: metric,
      label: metric === 'spend' ? '消耗' : '调用次数',
      colorIndex: 0,
    }]),
    [palette, metric],
  );
  const platformConfig = useMemo(
    () => buildLiquidChartConfig(palette, [
      { key: 'inputK', label: '输入 Token (K)', colorIndex: 0 },
      { key: 'outputK', label: '输出 Token (K)', colorIndex: 1 },
    ]),
    [palette],
  );
  return (
    <ChartCard
      index={6}
      title={shown === 'platforms' ? '24h 平台 Token' : '模型排行'}
      className={HALF}
      controls={
        <>
          <CorbelSegmented small label="排行对象" items={week ? RANK_VIEWS : RANK_VIEWS.filter((item) => item.id !== 'week')} value={shown} onChange={setView} />
          {shown !== 'platforms' && (
            <CorbelSegmented small label="排行指标" items={METRICS} value={metric} onChange={setMetric} />
          )}
        </>
      }
    >
      {shown !== 'platforms' ? (
        <BarChart
          key={`bar-${shown}-${scope}-${metric}-${palette}`}
          data={top}
          categoryKey="model"
          categoryTitle={(row) => String(row.fullModel)}
          translateCategory={(row) => row.fullModel === '未知模型'}
          series={[metric]}
          config={modelConfig}
          layout="horizontal"
          sort="descending"
          highlight="max"
          labels="all"
          height={284}
          format={metric === 'spend' ? spendFormat(top.map((row) => row.spend)) : COUNT_FORMAT}
          empty="暂无数据"
          label={metric === 'spend' ? `${period}消耗最多的模型` : `${period}调用最多的模型`}
        />
      ) : (
        <BarChart
          key={`bar-platforms-${scope}-${palette}`}
          data={platforms
            .filter((row) => Number.isFinite(row.inputK) || Number.isFinite(row.outputK))
            .map((row) => ({ ...row, platform: platformLabel(row.platform) }))}
          categoryKey="platform"
          series={['inputK', 'outputK']}
          config={platformConfig}
          layout="vertical"
          stack="stacked"
          height={284}
          format={{ kind: 'number', decimals: 1 }}
          tickFormat={(value) => (value > 0 ? `${Math.round(value)}K` : '0')}
          empty="暂无数据"
          label="近 24 小时各平台的输入和输出 Token"
        />
      )}
    </ChartCard>
  );
}

function LatencyCard({ latency, scope }: { latency: Liquid['latencyAnalytics']; scope: Scope }) {
  const { language, t } = useI18n();
  const units = UNITS[language];
  const palette = useCorbelPalette();
  const [mode, setMode] = useState<'spectrum' | 'histogram'>('spectrum');
  const config = useMemo(
    () => buildLiquidChartConfig(palette, [
      { key: 'recent', label: t('近 24h'), colorIndex: 0 },
      { key: 'prev', label: t('前 24h'), colorIndex: 2 },
    ]),
    [palette, t],
  );
  return (
    <ChartCard
      index={7}
      title="响应耗时"
      controls={
        <>
          {Number.isFinite(latency.p50Ms) && (
            <span className="cb-muted mr-2 flex gap-2.5 text-xs tabular-nums">
              <span>P50 {formatDurationMs(latency.p50Ms)}</span>
              <span>P95 {formatDurationMs(latency.p95Ms)}</span>
              {latency.timeoutCount > 0 && <span>{`超时 ${latency.timeoutCount}`}</span>}
            </span>
          )}
          <CorbelSegmented small label="响应耗时图表" items={LATENCY_MODES} value={mode} onChange={setMode} />
        </>
      }
    >
      {mode === 'spectrum' ? (
        <RequestSpectrum
          key={`spectrum-${scope}`}
          data={latency.spectrum}
          scale={SPECTRUM_SCALE}
          target={latency.sloMs}
          targetLabel={t('目标')}
          height={264}
          unit={units.request}
          errorUnit={units.error}
          formatTime={(bucket) => formatDateTimeMinuteLocal(new Date(bucket.start).toISOString()).slice(5)}
          empty="暂无数据"
          label="近 48 小时请求耗时"
        />
      ) : (
        <Histogram
          key={`hist-${scope}-${palette}`}
          data={latency.okLatenciesRecent}
          compare={latency.okLatenciesPrev.length > 0 ? latency.okLatenciesPrev : undefined}
          config={config}
          series="recent"
          compareKey="prev"
          bins={16}
          limit={{ value: latency.histLimitMs, label: t('上限') }}
          references={[
            { stat: 'median', label: t('中位数') },
            { quantile: 0.9, label: 'P90' },
          ]}
          unit={units.call}
          format={{ kind: 'number', decimals: 0, unit: 'ms' }}
          height={264}
          empty="暂无数据"
          label="近 24 小时成功请求的耗时分布"
        />
      )}
    </ChartCard>
  );
}

export default DashboardCharts;
