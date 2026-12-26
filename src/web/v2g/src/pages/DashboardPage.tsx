import { lazy, Suspense, useEffect, useMemo, useRef, useState, type RefObject } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, CalendarCheck2, ChevronDown, Download, Zap } from 'lucide-react';
import { BarChart } from '@/components/liquid-charts/liquid/charts/bar';
import { Sparkline } from '@/components/liquid-charts/liquid/charts/line';
import { Gauge } from '@/components/liquid-charts/liquid/charts/ring';
import type { ChartConfig } from '@/components/liquid-charts/liquid/core';
import { usePageTheme } from '@/components/liquid-charts/liquid/core/page-theme';
import { CreditHost, LiquidCredit } from '@/components/liquid-charts/liquid/credit';
import { EnumLabel } from '@/components/shared/EnumLabel';
import { ErrorText } from '@/components/shared/ErrorText';
import { PiButton, PiMascot, type PiState } from '@/components/shared/PiMascot';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/controls';
import {
  CorbelInfoDot,
  CorbelKpiTile,
  CorbelLand,
  CorbelRiseTitle,
  CorbelSegmented,
  CorbelSurface,
} from '@/components/ui/corbel-dashboard';
import { cn } from '@/lib/utils';
import { buildLiquidChartConfig, useCorbelPalette } from '@/state/theme';
import { readDashboardChartsOpen, saveDashboardChartsOpen } from '../../../appLocalState';
import {
  formatDateTimeLocal,
  formatDurationMs,
  formatInteger,
  formatRelativeTime,
  formatTimeLocal,
  formatUsd,
} from '../../../domain/displayFormat';
import { enumLabelText, resolveEnumLabel } from '../../../domain/enumLabels';
import { useI18n } from '../../../i18n';
import { ChartCard } from './dashboard/ChartCard';
import {
  formatCompactNumber,
  formatCompactUsd,
  projectDashboard,
  spendDecimals,
  type DashboardChannelScope,
  type DashboardProjection,
} from './dashboard/dashboardPresentation';
import { QuickStart } from './dashboard/QuickStart';
import { useDashboardResources } from './dashboard/useDashboardResources';
import { ResourceFeedback } from './management/ResourceFeedback';

const DashboardCharts = lazy(() => import('./dashboard/DashboardCharts'));

const CHANNEL_SCOPES: readonly DashboardChannelScope[] = ['all', 'account', 'oauth'];

const TREND_METRICS: readonly { id: 'spend' | 'calls'; label: string }[] = [
  { id: 'spend', label: '消耗' },
  { id: 'calls', label: '调用' },
];

const OPS_VIEWS: readonly { id: 'sites' | 'connections'; label: string }[] = [
  { id: 'sites', label: '站点' },
  { id: 'connections', label: '连接' },
];

const TILE_INK_LIGHT_CONFIG: ChartConfig = {
  v: { label: '趋势', colors: { light: ['#14202a'], dark: ['#14202a'] } },
};
const TILE_INK_DARK_CONFIG: ChartConfig = {
  v: { label: '趋势', colors: { light: ['#f3f7f8'], dark: ['#f3f7f8'] } },
};

const GAUGE_COLOURS = {
  mono: ['#71717a', '#a1a1aa', '#f4f4f5'],
  ocean: ['#fb7185', '#38bdf8', '#2dd4bf'],
  other: ['#fb7185', '#fbbf24', '#34d399'],
};

function speedDotColor(ms: number): string {
  if (ms <= 500) return 'var(--cb-up)';
  if (ms <= 1500) return 'var(--cb-warn)';
  return 'var(--cb-down)';
}

/** 成功率和前一天相比变了几个百分点，不到 1 个点不写。 */
function signedPoints(delta: number | undefined): string {
  const points = Math.round(delta ?? 0);
  return points === 0 ? '' : `（${points > 0 ? '+' : ''}${points}）`;
}

type Resources = ReturnType<typeof useDashboardResources>;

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
          {resources.resource.error ? (
            <ErrorText error={resources.resource.error} expandable />
          ) : (
            '正在读取…'
          )}
        </p>
        {resources.resource.error && (
          <Button variant="secondary" className="mt-3" onClick={() => void resources.resource.reload()}>
            重试
          </Button>
        )}
      </CorbelSurface>
    );
  return (
    <DashboardContent
      scope={scope}
      setScope={changeScope}
      resources={resources}
      channelTabsRef={channelTabsRef}
    />
  );
}

function DashboardContent({
  scope,
  setScope,
  resources,
  channelTabsRef,
}: {
  scope: DashboardChannelScope;
  setScope: (scope: DashboardChannelScope) => void;
  resources: Resources;
  channelTabsRef: RefObject<HTMLDivElement | null>;
}) {
  const { t, language } = useI18n();
  const { insights, accounts, summary } = resources.resource.data!;
  // 两项数据分开读取，第一次调用可能只赶上其中一项。
  const called = summary.hasCalls || insights.scopeCounts.all > 0;
  const projection = useMemo(() => projectDashboard(resources.resource.data!), [resources.resource.data]);
  const { corbel, scopedConnections } = projection;
  const { action } = resources;
  const [chartsOpen, setChartsOpen] = useState(readDashboardChartsOpen);
  const toggleCharts = () => {
    saveDashboardChartsOpen(!chartsOpen);
    setChartsOpen(!chartsOpen);
  };
  const hasBothChannels = accounts.some((account) => account.oauthProvider)
    && accounts.some((account) => !account.oauthProvider);
  const checkinConnections = scopedConnections.filter((connection) => connection.checkin);

  const { unknownAccessCount, missingUsageCount, reason } = insights.coverage;
  const coverageNotes = [
    ...reason.map((item) => t(item)),
    unknownAccessCount > 0 ? `${formatInteger(unknownAccessCount)} 次调用分不清渠道` : '',
    missingUsageCount > 0 ? `${formatInteger(missingUsageCount)} 次调用没有 Token 数` : '',
  ].filter(Boolean);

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
  };

  return (
    <CorbelSurface className="space-y-4 overflow-x-clip">
      <CreditHost>
        <div className="flex min-h-9 flex-wrap items-center gap-x-3 gap-y-2.5">
          <CorbelRiseTitle text="仪表盘" className="mr-auto" />
          {called && !insights.coverage.complete && (
            <span className="cb-muted inline-flex items-center gap-1 text-control">
              统计不完整
              <CorbelInfoDot
                text={coverageNotes.join(language === 'en' ? '; ' : '；')}
              />
            </span>
          )}
          {/* 已经选了某个渠道时始终保留，否则没有调用记录后就切不回全部。 */}
          {(scope !== 'all' || (called && hasBothChannels)) && (
            <div ref={channelTabsRef} className="max-w-full overflow-x-auto">
              <CorbelSegmented
                tabs
                className="w-max min-w-max"
                label="接入渠道筛选"
                items={CHANNEL_SCOPES.map((id) => ({ id, label: enumLabelText(resolveEnumLabel('accessScope', id), t) }))}
                value={scope}
                onChange={setScope}
              />
            </div>
          )}
          {checkinConnections.length > 0 && (
            <Button
              onClick={() => void resources.checkinAccounts(checkinConnections.map((connection) => connection.accountId))}
              disabled={action.busy}
              variant="secondary"
              size="sm"
            >
              <CalendarCheck2 aria-hidden="true" />
              立即签到
            </Button>
          )}
        </div>

        <ResourceFeedback
          notice={action.notice}
          error={action.error || resources.resource.error}
        />
        <QuickStart accounts={accounts} called={called} />

        <div className="@container">
          <div className="grid grid-cols-12 gap-4">
            {called && (
              <>
                <KpiTiles corbel={corbel} scope={scope} />
                <HealthCard corbel={corbel} scope={scope} busy={action.busy} stale={resources.stale} />
                <TrendCard corbel={corbel} scope={scope} />
              </>
            )}
            {accounts.length > 0 && (
              <OpsCard
                projection={projection}
                resources={resources}
                scope={scope}
                className={called ? '@[1100px]:col-span-7' : undefined}
              />
            )}
            {called && (
              <>
                <FailuresCard corbel={corbel} />
                <div className="col-span-12 flex items-center justify-between gap-2">
                  <Button variant="secondary" size="sm" aria-expanded={chartsOpen} onClick={toggleCharts}>
                    {chartsOpen ? '收起图表' : '更多图表'}
                    <ChevronDown className={cn('transition-transform', chartsOpen && 'rotate-180')} aria-hidden="true" />
                  </Button>
                  <span title={formatDateTimeLocal(insights.generatedAt)} className="cb-faint mr-auto text-xs">
                    {`${formatRelativeTime(insights.generatedAt, language)}更新`}
                  </span>
                  {chartsOpen && (
                    <Button variant="ghost" size="sm" onClick={exportCsv}>
                      <Download aria-hidden="true" />
                      导出 24h 数据
                    </Button>
                  )}
                </div>
                {chartsOpen && (
                  <Suspense fallback={<p role="status" className="cb-muted col-span-12 text-sm">正在读取…</p>}>
                    <DashboardCharts projection={projection} scope={scope} />
                  </Suspense>
                )}
              </>
            )}
          </div>
        </div>

        {called && (
          <div className="flex justify-center pt-1">
            <LiquidCredit host />
          </div>
        )}
      </CreditHost>
    </CorbelSurface>
  );
}

function KpiTiles({ corbel, scope }: {
  corbel: DashboardProjection['corbel'];
  scope: DashboardChannelScope;
}) {
  const palette = useCorbelPalette();
  const dark = usePageTheme() === 'dark';
  // 黑白配色下第一张瓦片始终是深色。
  const firstDark = dark || palette === 'mono';
  const bars = (values: number[]) => values.map((v) => ({ id: '', v }));
  const mini = (values: number[], onDark: boolean, key: string, label: string) => (
    <BarChart
      key={`${key}-${scope}-${palette}-${onDark}`}
      data={bars(values)}
      categoryKey="id"
      series={['v']}
      config={onDark ? TILE_INK_DARK_CONFIG : TILE_INK_LIGHT_CONFIG}
      theme={onDark ? 'dark' : 'light'}
      material="flat"
      density="tile"
      labels="none"
      valueAxis="none"
      tooltip={false}
      height={46}
      gap={0.24}
      cornerRadius={2}
      insets={{ left: 2, right: 2, top: 4, bottom: 2 }}
      label={label}
    />
  );
  return (
    <section
      aria-label="核心指标"
      className="col-span-12 grid grid-cols-2 gap-3.5 @[900px]:grid-cols-4"
    >
      {Number.isFinite(corbel.totalBalance) ? (
        <CorbelKpiTile
          index={0}
          tone="sky"
          label="总余额"
          to="/sites"
          exact={formatUsd(corbel.totalBalance, { exact: true })}
          value={corbel.totalBalance}
          format={formatCompactUsd}
          note={`${corbel.activeConnections}/${corbel.totalConnections} 个连接可用`}
        >
          {corbel.balanceBars.length > 1 && mini(corbel.balanceBars, firstDark, 'balance', '各站点余额')}
        </CorbelKpiTile>
      ) : (
        // 只用 API Key 接入时读不到余额。
        <CorbelKpiTile
          index={0}
          tone="sky"
          label="可用连接"
          to="/sites"
          value={corbel.activeConnections}
          format={(value) => `${Math.round(value)}/${corbel.totalConnections}`}
        />
      )}
      <CorbelKpiTile
        index={1}
        tone="mint"
        label="24h 消耗"
        to="/logs"
        exact={formatUsd(corbel.spend24h, { exact: true })}
        value={corbel.spend24h}
        format={(value) => formatCompactUsd(Number.isFinite(corbel.spend24h) ? value : Number.NaN)}
        delta={corbel.spendDelta}
      >
        <Sparkline
          key={`spend-${scope}-${dark}`}
          data={corbel.spendSpark}
          config={dark ? TILE_INK_DARK_CONFIG : TILE_INK_LIGHT_CONFIG}
          series="v"
          theme={dark ? 'dark' : 'light'}
          readout="none"
          height={46}
          label="近 24 小时消耗"
        />
      </CorbelKpiTile>
      <CorbelKpiTile
        index={2}
        tone="lemon"
        label="24h 调用"
        to="/logs"
        exact={formatInteger(corbel.calls24h)}
        value={corbel.calls24h}
        format={(value) => formatCompactNumber(Number.isFinite(corbel.calls24h) ? value : Number.NaN)}
        note={Number.isFinite(corbel.successRate24h)
          ? `成功率 ${Math.floor(corbel.successRate24h)}%${signedPoints(corbel.successRateDelta)}`
          : undefined}
      >
        {mini(corbel.callBars, dark, 'calls', '近 24 小时调用次数')}
      </CorbelKpiTile>
      <CorbelKpiTile
        index={3}
        tone="coral"
        label="24h Token"
        to="/logs"
        exact={formatInteger(corbel.tokens24h)}
        value={corbel.tokens24h}
        format={(value) => formatCompactNumber(Number.isFinite(corbel.tokens24h) ? value : Number.NaN)}
        delta={corbel.tokensDelta}
      >
        {mini(corbel.tokenEqualiser, dark, 'tokens', '近 24 小时 Token 用量')}
      </CorbelKpiTile>
    </section>
  );
}

function HealthCard({ corbel, scope, busy, stale }: {
  corbel: DashboardProjection['corbel'];
  scope: DashboardChannelScope;
  busy: boolean;
  /** 数据已经过期或上次刷新失败，还没有读到新数据。 */
  stale: boolean;
}) {
  const palette = useCorbelPalette();
  // .cb-ocean 始终为深色卡，用高亮度色阶。
  const config = useMemo<ChartConfig>(() => {
    const colours = palette === 'mono' || palette === 'ocean' ? GAUGE_COLOURS[palette] : GAUGE_COLOURS.other;
    return Object.fromEntries(['待优化', '稳态', '健康'].map((label, index) => [
      `band${index}`,
      { label, colors: { dark: [colours[index]!], light: [colours[index]!] } },
    ]));
  }, [palette]);
  const scored = Number.isFinite(corbel.healthScore);
  // 没有评分或评分过期时不知道现在是否正常，路由可用不等于调用正常。
  const known = scored && !stale;
  const mood: PiState = busy
    ? 'working'
    : !known
      ? 'unknown'
      : corbel.healthScore < 40
        ? 'error'
        : corbel.readyRoutes > 0
          ? 'success'
          : corbel.activeConnections > 0
            ? 'warning'
            : 'idle';
  return (
    <CorbelLand
      index={1}
      label="健康评分"
      className="cb-ocean col-span-12 flex flex-col p-5 max-sm:p-4 @[1100px]:col-span-4"
    >
      <header className="flex min-h-8 items-center justify-between gap-2">
        <h2 className="flex items-center gap-1.5 text-base font-semibold">
          健康评分
          <CorbelInfoDot text="近 24 小时：成功率占 60%，响应速度占 20%，可用连接占 20%。" />
        </h2>
        <PiButton
          state={mood}
          size={44}
          bubbleSide="bottom"
          label="和 π 打个招呼"
          greeting={corbel.readyRoutes === 0
            ? '还没有可用的路由'
            : known ? `${corbel.readyRoutes} 条路由畅通！` : `${corbel.readyRoutes} 条路由可用`}
        />
      </header>
      <div className="grid flex-1 content-center">
        {scored && (
          <Gauge
            key={`gauge-${scope}-${palette}`}
            value={corbel.healthScore}
            bands={[
              { key: 'band0', to: 50 },
              { key: 'band1', to: 80 },
              { key: 'band2', to: 100 },
            ]}
            config={config}
            domain={[0, 100]}
            sweep={220}
            target={80}
            theme="dark"
            height={212}
            labels="none"
            caption={false}
            format={{ kind: 'number', decimals: 0 }}
            label={known ? '健康评分' : '上次的健康评分'}
          />
        )}
        <p className="cb-muted py-1 text-center text-sm font-medium" aria-live="polite">
          {scored && stale ? '上次的评分，还没有更新' : corbel.healthHeadline}
        </p>
        {corbel.totalRoutes > 0 && (
          <Link
            to="/routes"
            className="cb-faint justify-self-center rounded-md px-1 text-xs tabular-nums underline-offset-4 hover:underline focus-visible:outline-2 focus-visible:outline-ring"
          >
            {`${corbel.readyRoutes}/${corbel.totalRoutes} 条路由可用`}
          </Link>
        )}
      </div>
    </CorbelLand>
  );
}

function TrendCard({ corbel, scope }: {
  corbel: DashboardProjection['corbel'];
  scope: DashboardChannelScope;
}) {
  const palette = useCorbelPalette();
  const [metric, setMetric] = useState<'spend' | 'calls'>('spend');
  const rows = corbel.hourlyBuckets
    .filter((bucket) => Number.isFinite(bucket[metric]))
    .map((bucket) => ({
      label: formatTimeLocal(bucket.fullLabel),
      fullLabel: formatDateTimeLocal(bucket.fullLabel),
      spend: bucket.spend,
      calls: bucket.calls,
    }));
  // 有调用的时段都没有数据时写明原因，不画一排 0。
  const data = rows.some((row) => row.calls > 0) ? rows : [];
  const config = useMemo(
    () => buildLiquidChartConfig(palette, [{
      key: metric,
      label: metric === 'spend' ? '消耗' : '调用次数',
      colorIndex: 0,
    }]),
    [palette, metric],
  );
  return (
    <ChartCard
      index={2}
      title="24h 趋势"
      className="@[1100px]:col-span-8"
      controls={
        <>
          {Number.isFinite(corbel.rpm) && (
            <span title="最近一分钟的调用次数和 Token" className="cb-muted mr-2 flex gap-2.5 text-xs tabular-nums">
              <span>RPM {formatCompactNumber(corbel.rpm)}</span>
              {Number.isFinite(corbel.tpm) && <span>TPM {formatCompactNumber(corbel.tpm)}</span>}
            </span>
          )}
          <CorbelSegmented small label="趋势指标" items={TREND_METRICS} value={metric} onChange={setMetric} />
        </>
      }
    >
      <BarChart
        key={`trend-${scope}-${metric}-${palette}`}
        data={data}
        categoryKey="label"
        categoryTitle={(row) => String(row.fullLabel)}
        series={[metric]}
        config={config}
        layout="vertical"
        highlight="max"
        highlightLabel="峰值"
        valueAxis="etched"
        cornerRadius={8}
        height={280}
        format={
          metric === 'spend'
            ? { kind: 'currency', decimals: spendDecimals(rows.map((row) => row.spend)) }
            : { kind: 'number', decimals: 0 }
        }
        empty={corbel.hourlyBuckets.some((bucket) => bucket.calls > 0)
          ? '近 24 小时的调用没有费用记录'
          : corbel.hourlyBuckets.some((bucket) => !Number.isFinite(bucket.calls))
            ? '统计不完整，无法确认近 24 小时有没有调用'
            : '近 24 小时没有调用'}
        label={metric === 'spend' ? '近 24 小时每小时消耗' : '近 24 小时每小时调用次数'}
      />
    </ChartCard>
  );
}

function OpsCard({ projection, resources, scope, className }: {
  projection: DashboardProjection;
  resources: Resources;
  scope: DashboardChannelScope;
  className?: string;
}) {
  const { siteInfoRows, scopedConnections } = projection;
  const { action, siteSpeeds } = resources;
  const [view, setView] = useState<'sites' | 'connections'>('sites');
  return (
    <ChartCard
      index={3}
      title="站点与连接"
      className={className}
      controls={
        <>
          <CorbelSegmented small label="站点与连接" items={OPS_VIEWS} value={view} onChange={setView} />
          {view === 'sites' ? (
            <Button
              onClick={() => void resources.probeSites(siteInfoRows.map((row) => row.site.id))}
              disabled={action.busy}
              variant="secondary"
              size="sm"
            >
              <Zap aria-hidden="true" />
              全部测速
            </Button>
          ) : (
            <Button asChild variant="ghost" size="sm">
              <Link to={scope === 'oauth' ? '/oauth' : '/sites'}>
                查看全部
                <ArrowRight aria-hidden="true" />
              </Link>
            </Button>
          )}
        </>
      }
    >
      <ul className="divide-y divide-[var(--cb-line)]">
        {view === 'sites'
          ? siteInfoRows.map(({ site, stats }) => {
              const probed = Object.hasOwn(siteSpeeds, site.id);
              const latency = probed ? siteSpeeds[site.id] : stats.avgLatencyMs;
              return (
                <li key={site.id} className="cb-row -mx-2 flex items-center justify-between gap-3 rounded-xl px-2 py-2.5">
                  <span translate="no" title={site.name} className="min-w-0 flex-1 truncate text-control font-semibold">
                    {site.name}
                  </span>
                  <Balance value={stats.totalBalance} />
                  <Button
                    aria-label={`测速 ${site.name}`}
                    onClick={() => void resources.probeSites([site.id])}
                    disabled={action.busy}
                    variant="secondary"
                    size="sm"
                    className="min-w-20 justify-center tabular-nums"
                  >
                    {latency != null && Number.isFinite(latency) ? (
                      <>
                        <span
                          className="size-1.5 rounded-full"
                          style={{ background: speedDotColor(latency) }}
                          aria-hidden="true"
                        />
                        {formatDurationMs(latency)}
                      </>
                    ) : probed ? '未通过' : '测速'}
                  </Button>
                </li>
              );
            })
          : scopedConnections.slice(0, 6).map((connection) => (
              <li key={connection.id} className="cb-row -mx-2 flex items-center gap-3 rounded-xl px-2 py-2.5">
                <div className="min-w-0 flex-1">
                  <p translate="no" title={connection.name} className="truncate text-control font-semibold">{connection.name}</p>
                  <p className="cb-faint truncate text-xs">
                    {connection.expired
                      ? <span className="text-[var(--cb-down)]">凭据已失效</span>
                      : <span translate="no" title={connection.site}>{connection.site}</span>}
                  </p>
                </div>
                {Number.isFinite(connection.latency) && (
                  <span title="24h 平均耗时" className="cb-faint shrink-0 text-xs tabular-nums">
                    {formatDurationMs(connection.latency)}
                  </span>
                )}
                <Balance value={connection.balance} />
                <Switch
                  aria-label={`启用连接 ${connection.name}`}
                  checked={connection.status === 'ok'}
                  disabled={action.busy || connection.expired}
                  onCheckedChange={(enabled) => void resources.toggleAccounts([connection.accountId], enabled)}
                />
              </li>
            ))}
      </ul>
    </ChartCard>
  );
}

/** API Key 等连接读不到余额，不显示。 */
function Balance({ value }: { value: number }) {
  if (!Number.isFinite(value)) return null;
  return (
    <span title={formatUsd(value, { exact: true })} className="cb-muted shrink-0 text-control tabular-nums">
      {formatCompactUsd(value)}
    </span>
  );
}

function FailuresCard({ corbel }: { corbel: DashboardProjection['corbel'] }) {
  const { t } = useI18n();
  const failures = corbel.recentFailures;
  return (
    <ChartCard
      index={4}
      title={corbel.failed24h > 0 ? `近期失败 ${formatInteger(corbel.failed24h)}` : '近期失败'}
      className="@[1100px]:col-span-5"
      controls={failures.length > 0 && (
        <Button asChild variant="ghost" size="sm">
          <Link to="/logs?status=failed">
            查看全部
            <ArrowRight aria-hidden="true" />
          </Link>
        </Button>
      )}
    >
      {failures.length === 0 ? (
        <div className="flex flex-col items-center gap-2 py-8 text-center">
          <PiMascot state="success" size={48} />
          <p className="cb-muted text-sm">近 24 小时没有失败</p>
        </div>
      ) : (
        <ul className="divide-y divide-[var(--cb-line)]">
          {failures.map((log) => (
            <li key={log.id}>
              <Link
                to={`/logs?detail=${log.id}`}
                className="cb-row -mx-2 flex items-center gap-3 rounded-xl px-2 py-2.5 focus-visible:outline-2 focus-visible:outline-ring"
              >
                <div className="min-w-0 flex-1">
                  <p className="truncate text-control font-semibold">
                    {log.modelActual || log.modelRequested
                      ? <span translate="no">{log.modelActual ?? log.modelRequested}</span>
                      : '未知模型'}
                  </p>
                  <p className="cb-faint truncate text-xs">
                    {log.siteName ? <span translate="no">{log.siteName}</span> : t('历史站点未知')} · <EnumLabel kind="terminationReason" value={log.terminationReason} />
                  </p>
                </div>
                <span className="cb-faint shrink-0 text-xs tabular-nums">{formatDateTimeLocal(log.createdAt)}</span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </ChartCard>
  );
}

export default DashboardPage;
