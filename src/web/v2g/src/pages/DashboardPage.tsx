import { lazy, Suspense, useMemo, useState } from 'react';
import { CalendarCheck2, ChevronDown, Download } from 'lucide-react';
import { CreditHost, LiquidCredit } from '@/components/liquid-charts/liquid/credit';
import { useFilters } from '@/components/shared/address';
import { ErrorText } from '@/components/shared/ErrorText';
import type { LampState } from '@/components/shared/Lamps';
import type { PiState } from '@/components/shared/PiMascot';
import { Button } from '@/components/ui/button';
import {
  CorbelInfoDot,
  CorbelRiseTitle,
  CorbelSegmented,
  CorbelSurface,
} from '@/components/ui/corbel-dashboard';
import { cn } from '@/lib/utils';
import { readDashboardChartsOpen, saveDashboardChartsOpen } from '../../../appLocalState';
import {
  formatDateTimeLocal,
  formatInteger,
  formatRelativeTime,
} from '../../../domain/displayFormat';
import { useI18n } from '../../../i18n';
import { checksIn } from './checkin/checkinPresentation';
import { useCheckin } from './checkin/useCheckin';
import {
  projectDashboard,
  type DashboardChannelScope,
  type DashboardProjection,
} from './dashboard/dashboardPresentation';
import { AttentionList } from './dashboard/AttentionList';
import { Figures, HealthLine } from './dashboard/Figures';
import { OPS_LISTS, OpsCard } from './dashboard/OpsCard';
import { QuickStart } from './dashboard/QuickStart';
import { Switchboard } from './dashboard/Switchboard';
import { TrendCard } from './dashboard/TrendCard';
import { useAttention } from './dashboard/useAttention';
import { useDashboardEditors } from './dashboard/DashboardEditors';
import { useDashboardResources } from './dashboard/useDashboardResources';
import { useProbes } from './dashboard/useProbes';
import { useRecentCalls } from './dashboard/useRecentCalls';
import { ResourceFeedback } from './management/ResourceFeedback';
import { useDownstreamKeys } from './management/resourceQueries';

const DashboardCharts = lazy(() => import('./dashboard/DashboardCharts'));

const CHANNEL_SCOPES = ['all', 'account', 'oauth'] as const satisfies readonly DashboardChannelScope[];
/** 旁边停着详情时也要和标题排在一行，只有第一个写全。 */
const SCOPE_LABELS: Record<DashboardChannelScope, string> = { all: '全部渠道', account: '账号', oauth: 'OAuth' };

const NO_ACCOUNTS: DashboardData['accounts'] = [];

type Resources = ReturnType<typeof useDashboardResources>;
type DashboardData = NonNullable<Resources['data']>;

/** 第一次调用可能只赶上其中一项，两项分开读取，有一项算有就是调用过。 */
const hasCalled = ({ summary, insights }: DashboardData) => summary.hasCalls || insights.scopeCounts.all > 0;

export function DashboardPage() {
  const { values, place, setter } = useFilters({ scope: CHANNEL_SCOPES, list: OPS_LISTS });
  const { scope } = values;
  const resources = useDashboardResources(scope, place);
  const { data, error, reload, switching } = resources;
  const called = data !== null && hasCalled(data);
  const projection = useMemo(() => data && projectDashboard(data), [data]);
  const keys = useDownstreamKeys();
  const recent = useRecentCalls(data?.scope ?? scope);
  const attention = useAttention({
    scope,
    shownScope: data?.scope ?? scope,
    view: place,
    enabled: called,
    accounts: data?.accounts ?? NO_ACCOUNTS,
    recent,
    dashboardRead: data?.insights,
    dashboardError: error,
    power: resources.power,
    keys,
  });
  const editors = useDashboardEditors({ accounts: data?.accounts, keys: keys.data, sites: data?.sites, queue: attention });
  const status = statusOf(called ? projection?.corbel : undefined, attention, resources.stale);
  const { checkin, busy } = useCheckin(data?.accounts);
  const checkins = data?.accounts.filter(
    (account) => checksIn(account) && (scope === 'all' || (scope === 'oauth') === !!account.oauthProvider),
  ) ?? [];
  const hasBothChannels = data !== null && new Set(data.accounts.map((account) => !account.oauthProvider)).size > 1;
  return (
    // 左右各放宽 12 像素，直接写在页面上的列表行高亮时不会被切掉。
    <CorbelSurface className="-mx-3 space-y-8 overflow-x-clip px-3 max-sm:space-y-6">
      {/* 放不下一行时，签到留在标题旁边，评分和筛选各占一行。 */}
      <div className="@container">
        <header className="grid grid-cols-[1fr_auto] items-center gap-x-3 @xl:grid-cols-[1fr_auto_auto]">
          <div className="flex min-h-10 min-w-0 flex-wrap items-baseline gap-x-5 gap-y-1 @max-xl:contents">
            <div className="flex min-w-0 items-center gap-3 @max-xl:min-h-10">
              {/* 和下面每一行的灯在一条竖线上：大灯是小灯的总和。 */}
              <span
                data-state={status.lamp}
                aria-hidden="true"
                className={cn('cb-lamp h-7 w-1.5 shrink-0 rounded-full', !status.lamp && 'cb-lamp-wait')}
              />
              <CorbelRiseTitle live text={status.title ?? '仪表盘'} delay={data || error ? 0 : 0.35} className="min-w-0 self-baseline @max-xl:self-center" />
            </div>
            {projection && called && (
              <HealthLine
                corbel={projection.corbel}
                stale={resources.stale}
                headline={status.asks}
                className="@max-xl:order-2 @max-xl:col-span-2 @max-xl:mt-1"
              />
            )}
          </div>
          <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-2.5 empty:hidden @max-xl:order-3 @max-xl:col-span-2 @max-xl:mt-4">
            {data && called && <Incomplete coverage={data.insights.coverage} />}
            {/* 已经选了某个渠道时始终保留，否则没有调用记录后就切不回全部。 */}
            {(scope !== 'all' || (hasBothChannels && called)) && (
              <div className="max-w-full overflow-x-auto max-sm:w-full">
                <CorbelSegmented
                  tabs
                  fit
                  className="w-max min-w-max max-sm:w-full"
                  label="接入渠道筛选"
                  items={CHANNEL_SCOPES.map((id) => ({ id, label: SCOPE_LABELS[id] }))}
                  value={scope}
                  onChange={setter('scope')}
                />
              </div>
            )}
          </div>
          {checkins.length > 0 && (
            <Button
              onClick={() => checkin(checkins.map(({ id }) => id))}
              loading={busy}
              variant="secondary"
              size="sm"
              className="@max-xl:order-1"
            >
              <CalendarCheck2 aria-hidden="true" />
              立即签到
            </Button>
          )}
        </header>
      </div>
      {data && projection ? (
        <>
          <ResourceFeedback error={error} retry={() => void reload()} />
          <div
            aria-busy={switching}
            className={cn('space-y-4 transition-opacity duration-300', switching && 'opacity-50 delay-150')}
          >
            {called && (
              <AttentionList key={data.scope} queue={attention} openId={editors.openId} onOpen={editors.open} />
            )}
            <DashboardContent
              data={data}
              keys={keys}
              projection={projection}
              called={called}
              ready={attention.ready}
              recent={recent}
              resources={resources}
              list={values.list}
              onList={setter('list')}
              checkingIn={busy}
            />
          </div>
        </>
      ) : error ? (
        <div>
          <p role="alert" className="cb-muted"><ErrorText error={error} expandable /></p>
          <Button variant="secondary" className="mt-3" onClick={() => void reload()}>重试</Button>
        </div>
      ) : (
        <p role="status" className="cb-muted">正在读取…</p>
      )}
      {editors.panels}
    </CorbelSurface>
  );
}

function Incomplete({ coverage }: { coverage: DashboardData['insights']['coverage'] }) {
  const { t, language } = useI18n();
  if (coverage.complete) return null;
  const { unknownAccessCount, missingUsageCount, reason } = coverage;
  const notes = [
    ...reason.map((item) => t(item)),
    unknownAccessCount > 0 ? `${formatInteger(unknownAccessCount)} 次调用分不清渠道` : '',
    missingUsageCount > 0 ? `${formatInteger(missingUsageCount)} 次调用没有 Token 数` : '',
  ].filter(Boolean);
  return (
    <span className="cb-muted inline-flex items-center gap-1 text-control">
      统计不完整
      <CorbelInfoDot text={notes.join(language === 'en' ? '; ' : '；')} />
    </span>
  );
}

/** 标题旁的灯和标题说的话。还说不准时只写页面名称，不先说“运行平稳”。 */
function statusOf(
  corbel: DashboardProjection['corbel'] | undefined,
  { known, ready, waiting, worst }: ReturnType<typeof useAttention>,
  stale: boolean,
): { lamp?: LampState; title?: string; asks: boolean } {
  if (corbel && known && waiting > 0) {
    return { lamp: worst ?? 'off', title: `${waiting} 件事需要处理`, asks: corbel.healthScore < 80 };
  }
  if (!corbel || !ready) return { asks: false };
  const { healthScore: score, healthHeadline: title } = corbel;
  if (stale || !Number.isFinite(score)) return { lamp: 'off', asks: true };
  return { lamp: score < 40 ? 'error' : score < 70 ? 'warn' : 'on', title, asks: false };
}

function DashboardContent({ data, keys, projection, called, ready, recent, resources: { power, stale }, list, onList, checkingIn }: {
  data: DashboardData;
  keys: ReturnType<typeof useDownstreamKeys>;
  projection: DashboardProjection;
  called: boolean;
  ready: boolean;
  recent: ReturnType<typeof useRecentCalls>;
  resources: Resources;
  list: (typeof OPS_LISTS)[number];
  onList: (list: (typeof OPS_LISTS)[number]) => void;
  checkingIn: boolean;
}) {
  const { language } = useI18n();
  const { scope, insights, accounts } = data;
  const { corbel } = projection;
  const probes = useProbes(accounts);
  const [chartsOpen, setChartsOpen] = useState(readDashboardChartsOpen);
  const toggleCharts = () => {
    saveDashboardChartsOpen(!chartsOpen);
    setChartsOpen(!chartsOpen);
  };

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
    <CreditHost>
      <QuickStart accounts={accounts} keys={keys} power={power} called={called} />
      {called && (
        <>
          <Figures corbel={corbel} />
          <Switchboard
            scope={scope}
            recent={recent}
            accounts={accounts}
            keys={keys.data}
            power={power}
            probes={probes}
            operator={{
              state: moodOf(corbel, { busy: checkingIn || probes.busy, stale, ready }),
              greeting: ready && corbel.readyRoutes === 0
                ? '还没有可用的路由'
                : ready && Number.isFinite(corbel.healthScore) && !stale
                  ? `${corbel.readyRoutes} 条路由畅通！`
                  : `${corbel.readyRoutes} 条路由可用`,
            }}
          />
        </>
      )}
      <div className="@container">
        <div className="grid grid-cols-12 gap-4">
          {accounts.length > 0 && (
            <OpsCard
              projection={projection}
              scope={scope}
              list={list}
              onList={onList}
              power={power}
              probes={probes}
              className={called ? '@[1100px]:col-span-7' : undefined}
            />
          )}
          {called && (
            <>
              <TrendCard corbel={corbel} scope={scope} className="flex flex-col @[1100px]:col-span-5" />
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
      {called && chartsOpen && (
        <div className="flex justify-center pt-1">
          <LiquidCredit host />
        </div>
      )}
    </CreditHost>
  );
}

/** π 的神情。没有评分或评分过期时不知道现在是否正常，路由可用不等于调用正常。 */
function moodOf(corbel: DashboardProjection['corbel'], { busy, stale, ready }: { busy: boolean; stale: boolean; ready: boolean }): PiState {
  if (!ready) return 'unknown';
  if (busy) return 'working';
  if (stale || !Number.isFinite(corbel.healthScore)) return 'unknown';
  if (corbel.healthScore < 40) return 'error';
  if (corbel.readyRoutes > 0) return 'success';
  return corbel.activeConnections > 0 ? 'warning' : 'idle';
}

export default DashboardPage;
