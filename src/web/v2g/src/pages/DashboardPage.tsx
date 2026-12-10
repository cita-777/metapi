import { formatUsd, formatInteger, formatDurationMs, formatDateTimeLocal, formatTimeLocal, getGreeting } from '../../../domain/displayFormat';
import { EnumLabel } from '@/components/shared/EnumLabel';
import { enumLabelText, resolveEnumLabel } from '../../../domain/enumLabels';
import { formatMessage, useI18n } from '../../../i18n';
import { useEffect, useMemo, useRef, useState, type RefObject } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'motion/react';
import { ArrowRight, CalendarCheck2, Check, Clock, Download, Power, Zap } from 'lucide-react';
import { BarChart } from '@/components/liquid-charts/liquid/charts/bar';
import { Alluvial } from '@/components/liquid-charts/liquid/charts/relations';
import { Sparkline } from '@/components/liquid-charts/liquid/charts/line';
import { DonutChart, Gauge, ProgressRings } from '@/components/liquid-charts/liquid/charts/ring';
import type { ChartConfig } from '@/components/liquid-charts/liquid/core';
import { usePageTheme } from '@/components/liquid-charts/liquid/core/page-theme';
import { CreditHost, LiquidCredit } from '@/components/liquid-charts/liquid/credit';
import { toast } from '@/components/ui/toast';
import { Button } from '@/components/ui/button';
import { useSidebar } from '@/components/ui/sidebar';
import { compactAlluvialStages } from './dashboard/chartLayout';
import { Switch } from '@/components/ui/controls';
import {
  CORBEL_CALM,
  CorbelInfoDot,
  CorbelKpiTile,
  CorbelLand,
  CorbelOdometer,
  CorbelRiseTitle,
  CorbelSegmented,
  CorbelSurface,
} from '@/components/ui/corbel-dashboard';
import { PiButton, PiMascot, type PiState } from '@/components/shared/PiMascot';
import { DashboardLiquidSection } from '@/pages/dashboard/DashboardLiquidSection';
import {
  projectDashboard,
  formatCompactNumber,
  formatCompactUsd,
  type DashboardChannelScope,
} from './dashboard/dashboardPresentation';
import { useDashboardResources } from './dashboard/useDashboardResources';
import { CORBEL_LIQUID_PALETTES, buildLiquidChartConfig, useCorbelPalette } from '@/state/theme';

const CHANNEL_SCOPES: readonly DashboardChannelScope[] = ['all', 'account', 'oauth'];

const BAR_METRICS: readonly { id: 'spend' | 'calls'; label: string }[] = [
  { id: 'spend', label: '消耗 $' },
  { id: 'calls', label: '调用量' },
];

const ALLUVIAL_MODES: readonly { id: 'outcome' | 'spend'; label: string }[] = [
  { id: 'outcome', label: '调用链路' },
  { id: 'spend', label: '消耗去向' },
];

const DONUT_MODES: readonly {
  id: 'provider' | 'site' | 'model';
  label: string;
}[] = [
  { id: 'provider', label: '厂商' },
  { id: 'site', label: '站点' },
  { id: 'model', label: '模型' },
];

const OPS_MODES: readonly { id: 'sites' | 'connections'; label: string }[] = [
  { id: 'sites', label: '站点测速' },
  { id: 'connections', label: '上游连接' },
];

const TILE_INK_LIGHT_CONFIG: ChartConfig = {
  v: {
    label: '趋势',
    colors: { light: ['#14202a'], dark: ['#14202a'] },
  },
  rate: {
    label: '成功率',
    colors: { light: ['#14202a'], dark: ['#14202a'] },
  },
};

const TILE_INK_DARK_CONFIG: ChartConfig = {
  v: {
    label: '余额',
    colors: { light: ['#f3f7f8'], dark: ['#f3f7f8'] },
  },
};

function speedDotColor(ms: number): string {
  if (ms <= 500) return 'var(--cb-up)';
  if (ms <= 1500) return 'var(--cb-warn)';
  return 'var(--cb-down)';
}

const formatCorbelUsd = formatCompactUsd;

export function DashboardPage() {
  const [scope, setScope] = useState<DashboardChannelScope>('all');
  const resources = useDashboardResources(scope);
  const channelTabsRef = useRef<HTMLDivElement>(null);
  const restoreChannelFocus = useRef(false);
  useEffect(() => {
    if (!resources.resource.data || !restoreChannelFocus.current) return;
    restoreChannelFocus.current = false;
    const tabs = channelTabsRef.current;
    // 渠道查询会暂时卸载内容。仅恢复原来在标签栏内的焦点，不抢占用户的新焦点。
    if (document.activeElement === document.body || tabs?.contains(document.activeElement)) {
      tabs?.querySelector<HTMLButtonElement>('[role="tab"][aria-selected="true"]')?.focus({ preventScroll: true });
    }
  }, [resources.resource.data]);
  const changeScope = (next: DashboardChannelScope) => {
    if (next === scope) return;
    restoreChannelFocus.current = channelTabsRef.current?.contains(document.activeElement) ?? false;
    setScope(next);
  };
  if (!resources.resource.data)
    return (
      <CorbelSurface>
        <CorbelRiseTitle text="仪表盘" />
        <p role={resources.resource.error ? 'alert' : 'status'} className="cb-muted mt-4">
          {resources.resource.error?.message ?? '正在读取真实指标…'}
        </p>
        {resources.resource.error && (
          <Button variant="secondary" className="mt-3" onClick={() => void resources.resource.reload()}>
            重试
          </Button>
        )}
      </CorbelSurface>
    );
  return <DashboardContent scope={scope} setScope={changeScope} resources={resources} channelTabsRef={channelTabsRef} />;
}

function DashboardContent({
  scope,
  setScope,
  resources,
  channelTabsRef,
}: {
  scope: DashboardChannelScope;
  setScope: (scope: DashboardChannelScope) => void;
  resources: ReturnType<typeof useDashboardResources>;
  channelTabsRef: RefObject<HTMLDivElement | null>;
}) {
  const { t, language } = useI18n();
  const navigate = useNavigate();
  const { isNarrow } = useSidebar();
  const palette = useCorbelPalette();
  const chartTheme = usePageTheme();
  const data = resources.resource.data!;
  const { overview, corbel, liquid, siteInfoRows, scopedConnections } = useMemo(
    () => projectDashboard(data, t),
    [data, t],
  );
  const { siteSpeeds, action } = resources;
  const probing = action.busy;
  const [barMetric, setBarMetric] = useState<'spend' | 'calls'>('spend');
  const [alluvialMode, setAlluvialMode] = useState<'outcome' | 'spend'>('outcome');
  const [donutMode, setDonutMode] = useState<'provider' | 'site' | 'model'>('provider');
  const [opsTab, setOpsTab] = useState<'sites' | 'connections'>('sites');
  const [exported, setExported] = useState(false);
  const allConnectionsActive =
    scopedConnections.length > 0 &&
    scopedConnections.every((connection) => connection.status === 'ok');
  const toggleAllConnections = () =>
    void resources.toggleAccounts(
      scopedConnections.map((connection) => connection.accountId),
      !allConnectionsActive,
    );
  const runCheckinAll = () =>
    void resources.checkinAccounts(
      scopedConnections
        .filter((connection) => connection.checkin)
        .map((connection) => connection.accountId),
    );
  const runProbeAll = () => void resources.probeSites(siteInfoRows.map((row) => row.site.id));
  const runProbeOne = (siteId: number) => void resources.probeSites([siteId]);

  const exportCsv = () => {
    const rows = [
      ['Window (UTC)', 'Spend ($)', 'Calls', 'Tokens', 'Success Rate (%)', 'Complete'],
      ...corbel.hourlyBuckets.map((b) => [
        b.fullLabel,
        Number.isFinite(b.spend) ? b.spend.toFixed(4) : '',
        Number.isFinite(b.calls) ? String(b.calls) : '',
        Number.isFinite(b.tokens) ? String(b.tokens) : '',
        b.successRate === null ? '' : b.successRate.toFixed(1),
        String(b.complete),
      ]),
    ];
    const csv = rows.map((r) => r.join(',')).join('\n');
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = `metapi-dashboard-${scope}-${corbel.anchorDay}.csv`;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    setExported(true);
    toast.success('已导出 24h 指标快照 CSV');
    window.setTimeout(() => setExported(false), 1800);
  };

  const heroPiState: PiState = probing
    ? 'working'
    : corbel.healthScore < 40
      ? 'error'
      : corbel.readyRoutes > 0
        ? 'success'
        : corbel.activeConnections > 0
          ? 'warning'
          : 'idle';

  // KPI 微型 Liquid 图表数据
  const isDarkMode = chartTheme === 'dark';
  const isDarkSkyTile = isDarkMode || palette === 'mono';
  const tileMiniConfig = isDarkMode ? TILE_INK_DARK_CONFIG : TILE_INK_LIGHT_CONFIG;
  const tileMiniTheme = isDarkMode ? 'dark' : 'light';
  const balanceMiniRows = useMemo(
    () =>
      corbel.balanceBars.map((v) => ({
        id: '',
        v,
      })),
    [corbel.balanceBars],
  );
  const tokenMiniRows = useMemo(
    () =>
      corbel.tokenEqualiser.map((v) => ({
        id: '',
        v,
      })),
    [corbel.tokenEqualiser],
  );

  // 网关健康评分 Liquid Gauge 配置（.cb-ocean 始终为深色卡，采用高亮度通透色阶避免暗底偏暗发脏）
  const gaugeConfig = useMemo<ChartConfig>(() => {
    if (palette === 'mono') {
      return {
        warn: { label: '待优化', colors: { dark: ['#71717a'], light: ['#71717a'] } },
        steady: { label: '稳态', colors: { dark: ['#a1a1aa'], light: ['#a1a1aa'] } },
        healthy: { label: '健康', colors: { dark: ['#f4f4f5'], light: ['#f4f4f5'] } },
      };
    }
    if (palette === 'ocean') {
      return {
        warn: { label: '待优化', colors: { dark: ['#fb7185'], light: ['#fb7185'] } },
        steady: { label: '稳态', colors: { dark: ['#38bdf8'], light: ['#38bdf8'] } },
        healthy: { label: '健康', colors: { dark: ['#2dd4bf'], light: ['#2dd4bf'] } },
      };
    }
    return {
      warn: { label: '待优化', colors: { dark: ['#fb7185'], light: ['#fb7185'] } },
      steady: { label: '稳态', colors: { dark: ['#fbbf24'], light: ['#fbbf24'] } },
      healthy: { label: '健康', colors: { dark: ['#34d399'], light: ['#34d399'] } },
    };
  }, [palette]);

  // 24h 消耗与调用趋势 Liquid BarChart 数据与配置
  const hourlyBarRows = useMemo(
    () =>
      corbel.hourlyBuckets
        .filter((b) => Number.isFinite(b[barMetric]))
        .map((b) => ({
          label: formatTimeLocal(b.fullLabel),
          fullLabel: formatDateTimeLocal(b.fullLabel),
          spend: Number(b.spend.toFixed(3)),
          calls: b.calls,
        })),
    [corbel.hourlyBuckets, barMetric],
  );

  const hourlyAvg = useMemo(() => {
    const active = corbel.hourlyBuckets.filter((b) =>
      barMetric === 'spend' ? b.spend > 0 : b.calls > 0,
    );
    if (active.length === 0) return 0;
    const total = active.reduce((sum, b) => sum + (barMetric === 'spend' ? b.spend : b.calls), 0);
    return total / active.length;
  }, [corbel.hourlyBuckets, barMetric]);

  const hourlyBarConfig = useMemo(
    () =>
      buildLiquidChartConfig(palette, [
        {
          key: barMetric,
          label: barMetric === 'spend' ? '时段消耗 ($)' : '时段调用量',
          colorIndex: 0,
        },
      ]),
    [palette, barMetric],
  );

  // 冲击图 Liquid Alluvial 数据与色彩配置（调用链路 / 消耗去向）
  const activeAlluvial =
    alluvialMode === 'outcome' ? liquid.alluvialFlows.outcome : liquid.alluvialFlows.spend;

  const alluvialConfig = useMemo<ChartConfig>(() => {
    const pal = CORBEL_LIQUID_PALETTES[palette];
    const cfg: ChartConfig = {};
    const stageIndices = [0, 0, 0];
    for (const node of activeAlluvial.nodes) {
      if (alluvialMode === 'outcome' && node.stage === 2 && node.name === '成功') {
        cfg[node.key] = {
          label: t(node.name),
          colors: { light: ['#22735c'], dark: ['#34d399'] },
        };
      } else if (alluvialMode === 'outcome' && node.stage === 2 && node.name === '失败') {
        cfg[node.key] = {
          label: t(node.name),
          colors: { light: ['#c2410c'], dark: ['#fb7185'] },
        };
      } else if (alluvialMode === 'outcome' && node.stage === 2 && node.name === '停止') {
        cfg[node.key] = {
          label: t(node.name),
          colors: { light: ['#636360'], dark: ['#94a3b8'] },
        };
      } else {
        const idx = stageIndices[node.stage]!;
        stageIndices[node.stage] = idx + 1;
        cfg[node.key] = {
          label: node.name,
          translate: alluvialMode === 'outcome' || node.stage < 2 || ['其他', '历史站点未知'].includes(node.name),
          colors: {
            light: [pal.light[idx % pal.light.length]!],
            dark: [pal.dark[idx % pal.dark.length]!],
          },
        };
      }
    }
    return cfg;
  }, [activeAlluvial, alluvialMode, palette, t]);

  // 分段甜甜圈 Liquid DonutChart 数据与配置（厂商 / 站点 / 模型）
  const donutView = useMemo(() => {
    if (donutMode === 'site') {
      const parts = corbel.siteBalanceParts;
      return {
        title: '站点余额分布',
        info: '当前渠道下各上游站点可用余额占比（Top 4 站点与其余汇总）；支持平面/倾斜视图切换与图例筛选。',
        subtitle: `余额合计 ${formatCompactUsd(corbel.totalBalance)} · 覆盖 ${corbel.siteCount} 站`,
        centreLabel: '总余额',
        format: { kind: 'currencyCompact' as const, decimals: 1 },
        data: parts.map((p, i) => ({ key: `s${i}`, value: p.value, rawLabel: p.label })),
      };
    }
    if (donutMode === 'model') {
      const parts = corbel.topModelParts;
      return {
        title: '热门模型分布',
        info: '当前渠道下调用量 Top 4 模型与其余模型汇总占比；支持平面/倾斜视图切换与图例筛选。',
        subtitle: `覆盖 ${corbel.totalModels.toLocaleString('en-US')} 模型 · 样本 ${corbel.modelShareTotal.toLocaleString('en-US')} 次`,
        centreLabel: '样本调用',
        format: { kind: 'number' as const, decimals: 0 },
        data: parts.map((p, i) => ({ key: `m${i}`, value: p.value, rawLabel: p.label })),
      };
    }
    const parts = corbel.modelShareParts;
    return {
      title: '模型厂商分布',
      info: '按模型所属厂商统计的调用量占比（Top 4 显式厂商与其余厂商汇总）；支持平面/倾斜视图切换与图例筛选。',
      subtitle: `全部样本 ${corbel.modelShareTotal.toLocaleString('en-US')} 次调用`,
      centreLabel: '厂商调用',
      format: { kind: 'number' as const, decimals: 0 },
      data: parts.map((p, i) => ({ key: `v${i}`, value: p.value, rawLabel: p.label })),
    };
  }, [donutMode, corbel]);

  const donutConfig = useMemo(
    () =>
      buildLiquidChartConfig(
        palette,
        donutView.data.map((d, idx) => ({
          key: d.key,
          label: d.rawLabel,
          translate: donutMode === 'provider' || ['其他', '未知厂商', '未知模型', '历史站点未知'].includes(d.rawLabel),
          colorIndex: idx,
        })),
      ),
    [palette, donutView.data, donutMode],
  );

  return (
    <CorbelSurface className="space-y-4 overflow-x-clip">
      <CreditHost>
        {/* 1. 顶栏标题 + 问候 + 实时调用胶囊 */}
        <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
            <CorbelRiseTitle text="仪表盘" />
            <span className="cb-muted text-control">
              {formatMessage('{greeting} · 站点：{sites} · 模型：{models} · 服务端真实数据', { greeting: t(getGreeting()), sites: formatInteger(overview.totalSites), models: formatInteger(overview.totalModels) }, t)}
            </span>
          </div>

          <div
            className="cb-live-pill ml-auto inline-flex h-[34px] items-center gap-[7px] rounded-full pl-3 pr-[13px] text-control font-semibold"
            title="近 24 小时代理调用量与实时状态"
          >
            <span
              className="cb-ping relative h-[7px] w-[7px] rounded-full bg-current"
              aria-hidden="true"
            />
            <CorbelOdometer value={formatCompactNumber(corbel.calls24h)} />
            <span className="sr-only">
              近 24 小时 {formatCompactNumber(corbel.calls24h)} 次调用
            </span>
            <span className="font-medium max-sm:hidden">近 24h 调用</span>
          </div>
        </div>

        {/* 2. 控制栏：渠道分段选择器 + 快照时间 + 快捷动作胶囊 */}
        <motion.div
          className="flex flex-wrap items-center gap-x-3 gap-y-2.5"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.55, ease: CORBEL_CALM, delay: 0.05 }}
        >
          <div ref={channelTabsRef} className="max-w-full overflow-x-auto pb-1">
            <CorbelSegmented
              tabs
              className="w-max min-w-max"
              label="接入渠道筛选"
              items={CHANNEL_SCOPES.map((id) => ({ id, label: enumLabelText(resolveEnumLabel('accessScope', id), t) }))}
              counts={corbel.scopeCounts}
              value={scope}
              onChange={setScope}
            />
          </div>

          <span className="cb-muted inline-flex items-center gap-1.5 text-control max-md:hidden">
            <Clock size={14} aria-hidden="true" />
            {corbel.anchorWindowLabel}
          </span>

          <div className="ml-auto flex flex-wrap items-center gap-2">
            <Button
              type="button"
              onClick={toggleAllConnections}
              disabled={action.busy || scopedConnections.length === 0}
              variant="secondary" size="sm"
            >
              <Power size={14} aria-hidden="true" />
              {allConnectionsActive ? '停用连接' : '启用全部连接'}
            </Button>
            <Button
              type="button"
              onClick={runCheckinAll}
              disabled={action.busy || !scopedConnections.some((connection) => connection.checkin)}
              variant="secondary" size="sm"
            >
              <CalendarCheck2 size={14} aria-hidden="true" />
              所选连接签到
            </Button>
            <Button type="button" onClick={exportCsv} size="sm">
              {exported ? (
                <Check size={14} aria-hidden="true" />
              ) : (
                <Download size={14} aria-hidden="true" />
              )}
              {exported ? '已导出' : '导出 CSV'}
            </Button>
          </div>
        </motion.div>

        <div className="cb-well rounded-2xl px-4 py-3 text-xs" role="status">
          {data.insights.coverage.complete
            ? t('48 小时采集覆盖完整。')
            : formatMessage('部分覆盖：{reasons}。', { reasons: data.insights.coverage.reason.map((reason) => t(reason)).join(language === 'en' ? '; ' : '；') }, t)}{' '}
          {formatMessage('历史接入未知 {unknown} 条；Token 缺值 {missing} 条。统计按代理尝试计数，费用与 Token 仅汇总已知值。', {
            unknown: formatInteger(data.insights.coverage.unknownAccessCount),
            missing: formatInteger(data.insights.coverage.missingUsageCount),
          }, t)}
          {action.notice && <p className="mt-1">{action.notice}</p>}
          {(action.error || resources.resource.error) && (
            <p className="mt-1 text-destructive" role="alert">
              {action.error || resources.resource.error?.message}
            </p>
          )}
        </div>

        {/* 3. 全站 Bento 网格（全部图表由 Liquid Charts 驱动） */}
        <div className="@container">
          <div className="grid grid-cols-12 gap-4">
            {/* 3A. 顶部 4 张核心指标瓦片 + 微型 Liquid 图表 */}
            <section
              aria-label="核心运营指标"
              className="col-span-12 grid grid-cols-2 gap-3.5 @[900px]:grid-cols-4"
            >
              <CorbelKpiTile
                index={0}
                tone="sky"
                label="可用总余额"
                tip="当前渠道下全部上游账号的可用余额合计。"
                valueTitle={formatUsd(corbel.totalBalance, { exact: true })}
                value={corbel.totalBalance}
                format={(value) =>
                  Number.isFinite(corbel.totalBalance) ? formatCompactUsd(value) : '未知'
                }
                deltaLabel={`覆盖 ${corbel.siteCount} 站`}
                deltaNeutral
                compareText={`在线 ${corbel.activeConnections}/${corbel.totalConnections}`}
                moreLabel="查看站点管理"
                onMore={() => navigate('/sites')}
              >
                <BarChart
                  key={`kpi-bal-${scope}-${palette}-${chartTheme}`}
                  data={balanceMiniRows}
                  categoryKey="id"
                  series={['v']}
                  config={isDarkSkyTile ? TILE_INK_DARK_CONFIG : TILE_INK_LIGHT_CONFIG}
                  theme={isDarkSkyTile ? 'dark' : 'light'}
                  material="flat"
                  density="tile"
                  labels="none"
                  valueAxis="none"
                  tooltip={false}
                  height={44}
                  gap={0.28}
                  cornerRadius={3}
                  insets={{ left: 2, right: 2, top: 4, bottom: 2 }}
                  label="重点站点余额柱状缩略图"
                />
              </CorbelKpiTile>

              <CorbelKpiTile
                index={1}
                tone="mint"
                label="24h 消耗"
                tip="最近 24 小时在当前渠道下的上游接口费用合计。"
                valueTitle={formatUsd(corbel.spend24h, { exact: true })}
                value={corbel.spend24h}
                format={(value) =>
                  Number.isFinite(corbel.spend24h) ? formatCorbelUsd(value) : '未知'
                }
                delta={corbel.spendDelta}
                compareText="对比前 24h"
                moreLabel="查看使用日志"
                onMore={() => navigate('/logs')}
              >
                <Sparkline
                  key={`kpi-spend-${scope}-${chartTheme}`}
                  data={corbel.spendSpark}
                  config={tileMiniConfig}
                  series="v"
                  theme={tileMiniTheme}
                  readout="none"
                  height={46}
                  label="近 24h 消耗波动曲线"
                />
              </CorbelKpiTile>

              <CorbelKpiTile
                index={2}
                tone="lemon"
                label="24h 请求量"
                tip="最近 24 小时代理调用次数及整体成功率。"
                valueTitle={formatInteger(corbel.calls24h)}
                value={corbel.calls24h}
                format={(n) =>
                  formatCompactNumber(Number.isFinite(corbel.calls24h) ? n : Number.NaN)
                }
                delta={corbel.successRateDeltaPt}
                deltaPoints
                compareText={`失败 ${corbel.failed24h} 次`}
                moreLabel="查看可用性监控"
                onMore={() => navigate('/monitor')}
              >
                <ProgressRings
                  key={`kpi-rate-${scope}-${chartTheme}`}
                  data={
                    Number.isFinite(corbel.successRate24h)
                      ? [{ key: 'rate', value: corbel.successRate24h, goal: 100 }]
                      : []
                  }
                  config={tileMiniConfig}
                  theme={tileMiniTheme}
                  material="flat"
                  density="tile"
                  labels="none"
                  tooltip={false}
                  thickness={4}
                  height={56}
                  label={`近 24h 成功率 ${formatCompactNumber(corbel.successRate24h)}%`}
                />
              </CorbelKpiTile>

              <CorbelKpiTile
                index={3}
                tone="coral"
                label="24h Token 吞吐"
                tip="最近 24 小时输入与输出 Token 总吞吐量。"
                valueTitle={formatInteger(corbel.tokens24h)}
                value={corbel.tokens24h}
                format={(value) =>
                  Number.isFinite(corbel.tokens24h) ? formatCompactNumber(value) : '未知'
                }
                delta={corbel.tokensDelta}
                compareText={`TPM ${formatCompactNumber(corbel.tpm)}`}
                moreLabel="查看模型广场"
                onMore={() => navigate('/models')}
              >
                <BarChart
                  key={`kpi-tok-${scope}-${chartTheme}`}
                  data={tokenMiniRows}
                  categoryKey="id"
                  series={['v']}
                  config={tileMiniConfig}
                  theme={tileMiniTheme}
                  material="flat"
                  density="tile"
                  labels="none"
                  valueAxis="none"
                  tooltip={false}
                  height={46}
                  gap={0.22}
                  cornerRadius={2}
                  insets={{ left: 2, right: 2, top: 4, bottom: 2 }}
                  label="近 24h Token 吞吐节奏柱图"
                />
              </CorbelKpiTile>
            </section>

            {/* 3B. 左：深海焦点卡 · Liquid Gauge 网关健康评分 */}
            <CorbelLand
              index={1}
              label="网关健康评分"
              className="cb-ocean col-span-12 flex flex-col p-5 max-sm:p-4 @[700px]:grid @[700px]:grid-cols-2 @[700px]:items-center @[700px]:gap-x-6 @[1100px]:col-span-4 @[1100px]:flex"
            >
              <header className="mb-2 flex min-h-8 items-center justify-between gap-2 @[700px]:col-span-2">
                <h2 className="flex items-center gap-1.5 text-base font-semibold">
                  网关健康评分
                  <CorbelInfoDot text="综合近 24h 成功率、平均响应延迟与上游连接就绪度计算的 0–100 分健康度（Liquid Gauge）。" />
                </h2>
                <PiButton
                  state={heroPiState}
                  size={52}
                  bubbleSide="bottom"
                  label="和首页吉祥物 π 打个招呼"
                  greeting={
                    corbel.readyRoutes > 0
                      ? `${corbel.readyRoutes} 条路由畅通！`
                      : '点击启用上游连接试试～'
                  }
                />
              </header>

              {Number.isFinite(corbel.healthScore) ? (
                <Gauge
                  key={`gauge-${scope}-${palette}`}
                  value={corbel.healthScore}
                  bands={[
                    { key: 'warn', to: 50 },
                    { key: 'steady', to: 80 },
                    { key: 'healthy', to: 100 },
                  ]}
                  config={gaugeConfig}
                  domain={[0, 100]}
                  sweep={220}
                  target={80}
                  theme="dark"
                  height={212}
                  caption="满分 100 分"
                  format={{ kind: 'number', decimals: 0 }}
                  label="网关综合健康评分仪表盘"
                />
              ) : (
                <div className="flex h-[212px] items-center justify-center text-xl">
                  健康样本不足
                </div>
              )}

              <div className="flex flex-col @[1100px]:contents">
                <AnimatePresence mode="wait" initial={false}>
                  <motion.div
                    key={`${scope}-${corbel.healthHeadline}`}
                    className="mt-2 grid gap-1"
                    aria-live="polite"
                    initial={{ opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -6, transition: { duration: 0.18 } }}
                    transition={{ duration: 0.45, ease: CORBEL_CALM }}
                  >
                    <h3 className="text-sm font-semibold">{corbel.healthHeadline}</h3>
                    <p className="cb-muted text-control leading-relaxed">{corbel.healthNote}</p>
                  </motion.div>
                </AnimatePresence>

                <div className="mt-3 grid grid-cols-2 gap-2">
                  <div className="cb-well rounded-xl px-3 py-2">
                    <span className="cb-faint block text-xs">在线连接</span>
                    <b className="text-sm font-semibold">
                      {corbel.activeConnections} / {corbel.totalConnections}
                    </b>
                  </div>
                  <div className="cb-well rounded-xl px-3 py-2">
                    <span className="cb-faint block text-xs">可调度路由</span>
                    <b className="text-sm font-semibold">
                      {corbel.readyRoutes} / {corbel.totalRoutes}
                    </b>
                  </div>
                </div>

                <Button
                  type="button"
                  onClick={
                    corbel.activeConnections === 0
                      ? toggleAllConnections
                      : () => navigate('/routes')
                  }
                  variant="link" size="sm" className="mt-auto self-start rounded-none px-0 text-current"
                >
                  {corbel.activeConnections === 0 ? '一键启用连接提升评分' : '前往路由调度'}
                  <ArrowRight size={14} aria-hidden="true" />
                </Button>
              </div>
            </CorbelLand>

            {/* 3C. 右：Liquid BarChart · 24h 分段消耗与调用趋势 */}
            <CorbelLand
              index={2}
              label="24h 消耗与调用趋势"
              className="cb-pane col-span-12 p-5 max-sm:p-4 @[1100px]:col-span-8"
            >
              <header className="mb-3 flex min-h-8 flex-wrap items-center gap-x-2.5 gap-y-2">
                <div className="min-w-0">
                  <h2 className="flex items-center gap-1.5 text-base font-semibold">
                    24h 消耗与调用趋势
                    <CorbelInfoDot text="滚动 24 小时按小时统计调用尝试与已知费用；缺少覆盖的时段留空。" />
                  </h2>
                  <p className="cb-faint mt-0.5 text-xs">
                    {barMetric === 'spend'
                      ? `${formatCorbelUsd(corbel.spend24h)} · ${formatCompactNumber(corbel.calls24h)} 次调用${hourlyAvg > 0 ? ` · 虚线均值 ${formatCorbelUsd(hourlyAvg)}` : ''}`
                      : `${formatCompactNumber(corbel.calls24h)} 次调用 · 近 60 秒 ${formatCompactNumber(corbel.rpm)} RPM${hourlyAvg > 0 ? ` · 虚线均值 ${Math.round(hourlyAvg)} 次` : ''}`}
                  </p>
                </div>
                <div className="ml-auto">
                  <CorbelSegmented
                    small
                    label="趋势指标切换"
                    items={BAR_METRICS}
                    value={barMetric}
                    onChange={setBarMetric}
                  />
                </div>
              </header>

              <BarChart
                key={`24h-bar-${scope}-${barMetric}-${palette}`}
                data={hourlyBarRows}
                categoryKey="label"
                categoryTitle={(row) => String(row.fullLabel)}
                series={[barMetric]}
                config={hourlyBarConfig}
                layout="vertical"
                highlight="max"
                highlightLabel="峰值"
                valueAxis="etched"
                cornerRadius={8}
                height={310}
                references={
                  hourlyAvg > 0
                    ? [
                        {
                          value: Number(hourlyAvg.toFixed(3)),
                          label: '',
                        },
                      ]
                    : undefined
                }
                format={
                  barMetric === 'spend'
                    ? { kind: 'currency', decimals: 2 }
                    : { kind: 'number', decimals: 0 }
                }
                empty="近 24h 暂无调用记录"
                label="近 24 小时按小时消耗与调用量"
              />
            </CorbelLand>

            {/* 3D. 左：Liquid Alluvial · 请求路由与消耗去向冲击图 */}
            <CorbelLand
              index={3}
              label="流量去向冲击图"
              className="cb-pane col-span-12 p-5 max-sm:p-4 @[1100px]:col-span-7"
            >
              <header className="mb-3 flex min-h-8 flex-wrap items-center gap-x-2.5 gap-y-2">
                <div className="min-w-0">
                  <h2 className="flex items-center gap-1.5 text-base font-semibold">
                    {alluvialMode === 'outcome' ? '调用链路冲击图' : '消耗去向冲击图'}
                    <CorbelInfoDot
                      text={
                        alluvialMode === 'outcome'
                          ? '使用 Liquid Alluvial 呈现「上游平台 → 模型厂商 → 成功/异常结果」的队列流向，按结果着色，悬停任意节点或流带可追踪全链路。'
                          : '使用 Liquid Alluvial 呈现「模型厂商 → 上游平台 → 热门站点」的美元消耗流向，按厂商着色追踪预算去向。'
                      }
                    />
                  </h2>
                  <p className="cb-faint mt-0.5 text-xs">{activeAlluvial.summaryLabel}</p>
                </div>
                <div className="ml-auto">
                  <CorbelSegmented
                    small
                    label="冲击图维度切换"
                    items={ALLUVIAL_MODES}
                    value={alluvialMode}
                    onChange={setAlluvialMode}
                  />
                </div>
              </header>

              <Alluvial
                key={`alluvial-${scope}-${alluvialMode}-${palette}`}
                stages={compactAlluvialStages(activeAlluvial.stages, isNarrow, t)}
                paths={activeAlluvial.paths}
                categories={activeAlluvial.categories}
                config={alluvialConfig}
                colourBy={alluvialMode === 'outcome' ? 'outcome' : 'start'}
                labels="ends"
                height={300}
                nodeWidth={10}
                nodePadding={14}
                format={
                  alluvialMode === 'outcome'
                    ? { kind: 'number', decimals: 0 }
                    : { kind: 'currency', decimals: 2 }
                }
                empty={activeAlluvial.paths.length === 0 ? '当前渠道暂无流向样本数据' : false}
                label={
                  alluvialMode === 'outcome'
                    ? '上游平台到模型厂商与请求结果的调用链路冲击图'
                    : '模型厂商到上游平台与热门站点的消耗去向冲击图'
                }
              />
            </CorbelLand>

            {/* 3E. 右：Liquid DonutChart · 模型厂商 / 站点余额 / 热门模型占比 */}
            <CorbelLand
              index={4}
              label="模型与站点占比分布"
              className="cb-pane col-span-12 p-5 max-sm:p-4 @[1100px]:col-span-5"
            >
              <header className="mb-2 flex min-h-8 flex-wrap items-center gap-x-2.5 gap-y-2">
                <div className="min-w-0">
                  <h2 className="flex items-center gap-1.5 text-base font-semibold">
                    {donutView.title}
                    <CorbelInfoDot text={donutView.info} />
                  </h2>
                  <p className="cb-faint mt-0.5 text-xs">{donutView.subtitle}</p>
                </div>
                <div className="ml-auto">
                  <CorbelSegmented
                    small
                    label="分布维度切换"
                    items={DONUT_MODES}
                    value={donutMode}
                    onChange={setDonutMode}
                  />
                </div>
              </header>

              <DonutChart
                key={`donut-${scope}-${donutMode}-${palette}`}
                data={donutView.data.map(({ key, value }) => ({ key, value }))}
                config={donutConfig}
                centre="total"
                centreLabel={donutView.centreLabel}
                format={donutView.format}
                legend
                viewSwitch
                height={252}
                empty={donutView.data.length === 0 ? '当前渠道暂无分布数据' : false}
                label={`${donutView.title}环形占比图`}
              />
            </CorbelLand>

            {/* 4. Liquid Charts 深度观测（面积/折线趋势、能力雷达、延迟光谱/直方图、热门模型/平台柱图） */}
            <DashboardLiquidSection data={liquid} scope={scope} />

            {/* 5A. 左：节点与连接运维面板 */}
            <CorbelLand
              index={9}
              label="节点与连接速览"
              className="cb-pane col-span-12 p-5 max-sm:p-4 @[1100px]:col-span-7"
            >
              <header className="mb-3 flex min-h-8 flex-wrap items-center gap-2.5">
                <h2 className="flex items-center gap-1.5 text-base font-semibold">
                  节点与连接
                  <CorbelInfoDot text="对当前接入筛选中展示的站点执行真实模型探测，或启停所选上游连接。" />
                </h2>
                <div className="ml-auto flex flex-wrap items-center gap-2">
                  <CorbelSegmented
                    small
                    label="节点视图切换"
                    items={OPS_MODES}
                    value={opsTab}
                    onChange={setOpsTab}
                  />
                  {opsTab === 'sites' ? (
                    <Button
                      type="button"
                      onClick={runProbeAll}
                      disabled={action.busy || siteInfoRows.length === 0}
                      variant="secondary" size="sm"
                    >
                      <Zap size={13} aria-hidden="true" />
                      一键测速
                    </Button>
                  ) : (
                    <Button
                      type="button"
                      onClick={() => navigate('/models')}
                      variant="ghost" size="sm"
                    >
                      模型覆盖
                      <ArrowRight size={13} aria-hidden="true" />
                    </Button>
                  )}
                </div>
              </header>

              {opsTab === 'sites' ? (
                <div className="divide-y divide-[var(--cb-line)]">
                  {siteInfoRows.map(({ site, stats }) => {
                    const probedMs = siteSpeeds[site.id];
                    const displayMs = Object.hasOwn(siteSpeeds, site.id)
                      ? probedMs
                      : stats?.avgLatencyMs;
                    return (
                      <div
                        key={site.id}
                        className="cb-row -mx-2 flex items-center justify-between gap-3 rounded-xl px-2 py-2.5"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span translate="no" title={site.name} className="truncate text-control font-semibold">{site.name}</span>
                            <span className="cb-well cb-faint shrink-0 rounded-full px-2 py-0.5 text-xs font-semibold">
                              {site.platform}
                            </span>
                          </div>
                          <p title={`${t('余额')} ${t(formatCompactUsd(stats?.totalBalance ?? Number.NaN))} · ${formatMessage('账号：{accounts} · 模型：{models}', { accounts: formatInteger(stats?.accountCount ?? 0), models: formatInteger(stats?.modelCount ?? 0) }, t)}`} className="cb-faint mt-0.5 line-clamp-2 whitespace-normal break-words text-xs">
                            余额{' '}
                            <b className="font-semibold text-[var(--cb-text)]">
                              {formatCompactUsd(stats?.totalBalance ?? Number.NaN)}
                            </b>{' '}
                            · {formatMessage('账号：{accounts} · 模型：{models}', { accounts: formatInteger(stats?.accountCount ?? 0), models: formatInteger(stats?.modelCount ?? 0) }, t)}
                          </p>
                        </div>
                        <Button
                          type="button"
                          onClick={() => runProbeOne(site.id)}
                          disabled={action.busy}
                          variant="secondary" size="sm" className="font-mono"
                        >
                          {displayMs != null && Number.isFinite(displayMs) ? (
                            <>
                              <span
                                className="h-1.5 w-1.5 rounded-full"
                                style={{ background: speedDotColor(displayMs) }}
                                aria-hidden="true"
                              />
                              {formatDurationMs(displayMs)}
                            </>
                          ) : Object.hasOwn(siteSpeeds, site.id) ? (
                            '探测未通过'
                          ) : (
                            '测速'
                          )}
                        </Button>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="divide-y divide-[var(--cb-line)]">
                  {scopedConnections.slice(0, 6).map((conn) => (
                    <div
                      key={conn.id}
                      className="cb-row -mx-2 flex items-center gap-3 rounded-xl px-2 py-2.5"
                    >
                      <span
                        className="h-2 w-2 shrink-0 rounded-full"
                        style={{
                          background: conn.status === 'ok' ? 'var(--cb-up)' : 'var(--cb-faint)',
                        }}
                        aria-hidden="true"
                      />
                      <div className="min-w-0 flex-1">
                        <p translate="no" title={conn.name} className="truncate text-control font-semibold">{conn.name}</p>
                        <p title={`${conn.site} · ${formatMessage('模型：{models} · 余额：{balance}', { models: formatInteger(conn.modelCount), balance: formatCompactUsd(conn.balance) }, t)}`} className="cb-faint line-clamp-2 whitespace-normal break-words text-xs">
                          <span translate="no">{conn.site}</span> · {formatMessage('模型：{models} · 余额：{balance}', { models: formatInteger(conn.modelCount), balance: formatCompactUsd(conn.balance) }, t)}
                        </p>
                      </div>
                      <span className="cb-faint hidden shrink-0 font-mono text-xs sm:inline">
                        {formatDurationMs(conn.latency)}
                      </span>
                      <Switch
                        aria-label={`启用连接 ${conn.name}`}
                        checked={conn.status === 'ok'}
                        disabled={action.busy}
                        onCheckedChange={(enabled) =>
                          void resources.toggleAccounts([conn.accountId], enabled)
                        }
                      />
                    </div>
                  ))}
                </div>
              )}
            </CorbelLand>

            {/* 5B. 右：近期异常列表 */}
            <CorbelLand
              index={10}
              label="近期异常调用"
              className="cb-pane col-span-12 p-5 max-sm:p-4 @[1100px]:col-span-5"
            >
              <header className="mb-3 flex min-h-8 items-center gap-2">
                <h2 className="flex items-center gap-1.5 text-base font-semibold">
                  近期异常
                  <CorbelInfoDot text="近 24 小时内的上游失败请求样本，点击可定位对应模型或路由。" />
                </h2>
                <span
                  className="min-w-5 rounded-full px-1.5 text-center text-xs font-bold leading-[18px]"
                  style={{
                    background:
                      overview.proxy24hFailed > 0 ? 'var(--cb-down-soft)' : 'var(--cb-up-soft)',
                    color: overview.proxy24hFailed > 0 ? 'var(--cb-down)' : 'var(--cb-up)',
                  }}
                >
                  {overview.proxy24hFailed}
                </span>
                <Button
                  type="button"
                  onClick={() => navigate('/routes')}
                  variant="ghost" size="sm" className="ml-auto"
                >
                  排查路由
                  <ArrowRight size={13} aria-hidden="true" />
                </Button>
              </header>

              {overview.recentFailures.length === 0 ? (
                <div className="flex flex-col items-center py-8 text-center">
                  <PiMascot state="success" size={48} />
                  <p className="mt-2 text-sm font-semibold">暂无异常，π 放心了</p>
                </div>
              ) : (
                <div className="divide-y divide-[var(--cb-line)]">
                  {overview.recentFailures.map((log) => {
                    return (
                      <Link
                        key={log.id}
                        to={`/logs?detail=${log.id}`}
                        className="cb-row -mx-2 flex w-[calc(100%+1rem)] cursor-pointer flex-wrap items-center gap-x-3 gap-y-1 rounded-xl px-2 py-2.5 text-left focus-visible:outline-2 focus-visible:outline-ring"
                      >
                        <span
                          className="h-2 w-2 shrink-0 rounded-full"
                          style={{ background: 'var(--cb-down)' }}
                          aria-hidden="true"
                        />
                        <div className="min-w-0 flex-1">
                          <p className="truncate text-control font-semibold">
                            {log.modelActual || log.modelRequested ? (
                              <span translate="no">{log.modelActual ?? log.modelRequested}</span>
                            ) : '未知模型'}
                          </p>
                          <p translate="no" title={`${log.siteName || t('历史站点未知')} · ${enumLabelText(resolveEnumLabel('terminationReason', log.terminationReason), t)}`} className="cb-faint line-clamp-2 whitespace-normal break-words text-xs">
                            {log.siteName ? <span translate="no">{log.siteName}</span> : t('历史站点未知')} · <EnumLabel kind="terminationReason" value={log.terminationReason} />
                          </p>
                        </div>
                        <span className="cb-faint shrink-0 text-right font-mono text-xs max-sm:w-full">
                          {formatDateTimeLocal(log.createdAt)}
                        </span>
                      </Link>
                    );
                  })}
                </div>
              )}
            </CorbelLand>
          </div>
        </div>

        <div className="flex justify-center pt-1">
          <LiquidCredit host />
        </div>
      </CreditHost>
    </CorbelSurface>
  );
}

export default DashboardPage;
