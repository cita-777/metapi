import { useI18n } from '@/i18n';
import { useRef } from 'react';
import { Link } from 'react-router-dom';
import { CalendarClock } from 'lucide-react';
import { readId, useDrawerAddress, useFilters } from '@/components/shared/address';
import { DateTimeRange, dateTimeRangeLabel, readDateTime } from '@/components/shared/DateTimeRange';
import { Drawers } from '@/components/shared/Drawers';
import { useErrorText } from '@/components/shared/ErrorText';
import { FacetFilter } from '@/components/shared/FacetFilter';
import { Feed, useFeedState } from '@/components/shared/Feed';
import { LampNote, LineLamp } from '@/components/shared/Lamps';
import { EmptyMessage, PageHeading, listStatus } from '@/components/shared/ManagementUi';
import { Money } from '@/components/shared/Money';
import { RowTime } from '@/components/shared/RowTime';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { resolveConnectionLabel } from '../../../domain/connectionLabel';
import { formatDayLabel } from '../../../domain/displayFormat';
import type { CheckinItem, RuntimeSettingsView } from '../../../domain/operationsContracts';
import { CheckinDetail } from './checkin/CheckinDetail';
import { CheckinPanel } from './checkin/CheckinPanel';
import { balanceReward, CheckinReward, checkinLamp, checksIn, useCheckinName } from './checkin/checkinPresentation';
import { useCheckin } from './checkin/useCheckin';
import { useCheckinCard } from './checkin/useCheckinCard';
import { ResourceFeedback } from './management/ResourceFeedback';
import { useAccounts, useSites } from './management/resourceQueries';
import { cronLabel, readCron } from './operations/CronField';
import { useCheckinLogs, useRuntimeSettings } from './operations/useOperations';

const VIEWS = [
  { id: 'all', label: '全部' },
  { id: 'success', label: '成功' },
  { id: 'failed', label: '失败' },
  { id: 'skipped', label: '跳过' },
] as const;
const FILTERS = {
  view: VIEWS.map((view) => view.id),
  account: readId,
  site: readId,
  from: readDateTime,
  to: readDateTime,
};

/** 什么时候自动签到，同时是修改时间的入口。 */
function Schedule({ settings }: { settings: RuntimeSettingsView }) {
  const { language } = useI18n();
  if (!settings.checkinEnabled) return '自动签到已关闭';
  const when =
    settings.checkinScheduleMode === 'interval'
      ? `每 ${settings.checkinIntervalHours} 小时`
      : readCron(settings.checkinCron).mode === 'custom'
        ? '按自定义时间'
        : cronLabel(settings.checkinCron);
  return (
    <span>
      <span className="max-sm:hidden">{when}{(language === 'en' || /\d$/.test(when)) && ' '}</span>自动签到
    </span>
  );
}

const localTime = (value: string | null) => (value ? new Date(value).toISOString() : undefined);

/** 一次签到。成功时写奖励，没有签到时写原因；手机上奖励在右边，时间和站点移到名字下面。 */
function CheckinRow({
  item,
  name,
  beside,
  onRetry,
  open,
  onOpen,
  busy,
  waiting,
}: {
  item: CheckinItem;
  name: string;
  /** 站点或用户名，写在连接名旁边。 */
  beside: string;
  onRetry?: () => void;
  open: boolean;
  onOpen: () => void;
  busy: boolean;
  /** 正在重新签到。 */
  waiting: boolean;
}) {
  const errorText = useErrorText();
  const lamp = checkinLamp(item.status);
  // 成功时灯和奖励已经说明结果，只写没有签到的原因。
  const reason = lamp !== 'on' ? errorText(item.message || item.outcomeLabel) : '';
  const reward = (!!item.reward || item.balanceReward > 0) && item.status === 'success' && (
    <span className="shrink-0 text-sm font-semibold tabular-nums"><CheckinReward item={item} /></span>
  );
  return (
    <>
      <button
        type="button"
        data-line-main
        data-record="签到记录"
        aria-current={open || undefined}
        onClick={onOpen}
        className="cb-event"
      >
        <RowTime value={item.createdAt} className="[grid-area:time] @max-xl/paper:hidden" />
        <span className="grid justify-items-center [grid-area:mark]"><LineLamp state={lamp} waiting={waiting} /></span>
        <span className={cn('flex min-w-0 text-sm font-semibold [grid-area:title]', onRetry && '@max-xl/paper:pr-16')}>
          <span translate="no" title={name} className="truncate">{name}</span>
          <LampNote state={lamp} />
        </span>
        <span translate="no" title={beside || undefined} className="cb-faint truncate [grid-area:from] @max-xl/paper:hidden">{beside}</span>
        <span className={cn('flex min-w-0 items-center gap-2.5 [grid-area:note] @max-xl/paper:items-start', onRetry && 'pr-16')}>
          <RowTime value={item.createdAt} always className="@xl/paper:hidden" />
          {reward && <span className="contents @max-xl/paper:hidden">{reward}</span>}
          {item.verificationState === 'unverified' && <span className="shrink-0 font-medium text-[var(--cb-warn)]">奖励未核实</span>}
          {reason ? (
            <span
              translate="no"
              title={reason}
              className={cn('min-w-0 @max-xl/paper:line-clamp-2 @xl/paper:truncate', lamp === 'error' ? 'font-medium text-[var(--cb-down)]' : 'cb-faint')}
            >
              {reason}
            </span>
          ) : (
            <span translate="no" className="cb-faint truncate @xl/paper:hidden">{beside}</span>
          )}
        </span>
        <span className="[grid-area:end] @xl/paper:hidden">{reward}</span>
      </button>
      {onRetry && (
        <Button size="xs" variant="secondary" disabled={busy} onClick={onRetry} className="absolute top-1/2 right-2 z-[1] -translate-y-1/2">
          重试
        </Button>
      )}
    </>
  );
}

/** 当天一共到账多少，写在日期那一行，和下面的奖励对齐。 */
function DayTotal({ rows }: { rows: readonly CheckinItem[] }) {
  const total = rows.reduce((sum, item) => sum + balanceReward(item), 0);
  if (total <= 0 || rows.length < 2) return null;
  return (
    <span className="cb-event pointer-events-none absolute inset-0">
      <span className="text-sm font-semibold text-[var(--cb-text)] tabular-nums [grid-area:note] @max-xl/paper:[grid-area:end]">
        +<Money value={total} />
      </span>
    </span>
  );
}

export default function CheckinPage() {
  const feed = useFeedState();
  const filters = useFilters(FILTERS);
  const { view, account, site, from, to } = filters.values;
  const { language } = useI18n();
  const drawer = useDrawerAddress(['detail']);
  const accounts = useAccounts();
  const sites = useSites();
  const settings = useRuntimeSettings();
  const identify = useCheckinName(accounts.data?.accounts);
  const card = useCheckinCard(accounts.data?.accounts);
  const { checkin, checking, busy } = useCheckin(accounts.data?.accounts);
  const resource = useCheckinLogs({
    q: feed.q,
    status: view,
    accountId: account ? Number(account) : undefined,
    siteId: site ? Number(site) : undefined,
    from: localTime(from),
    to: localTime(to),
    offset: feed.offset,
    limit: feed.limit,
  });
  const { data } = resource;
  const detail = drawer.isOpen
    ? [...(data?.items ?? []), ...(card.records ?? [])].find((item) => String(item.id) === drawer.params.get('detail'))
    : undefined;
  // 只有“全部”的汇总带着每种结果的数量，切到某一种后沿用。成功的不写数量，手机上才放得下。
  const scopeKey = JSON.stringify([feed.q, account, site, from, to]);
  const counted = useRef<{ key: string; summary: NonNullable<typeof data>['summary'] }>(undefined);
  if (view === 'all' && data) counted.current = { key: scopeKey, summary: data.summary };
  const counts = counted.current?.key === scopeKey ? counted.current.summary : undefined;
  const chosen = accounts.data?.accounts.find((item) => String(item.id) === account && checksIn(item));
  const retryTargets = data?.retryTargets ?? [];
  const participants = accounts.data?.accounts.filter(checksIn) ?? [];
  // 每个连接只在最近的那条失败记录上重试。
  const latestFailures = new Set(retryTargets.map(target => target.logId));
  const retryRecord = ({ id: logId, accountId, identityRevision }: CheckinItem) => {
    if (accountId != null && identityRevision != null) checkin({ retryTargets: [{ logId, accountId, identityRevision }] });
  };
  return (
    <div className="space-y-5">
      <PageHeading
        title="签到记录"
        action={
          <>
            {settings.data && (participants.length > 0 || !!data?.total) && (
              <Button size="sm" variant="ghost" asChild>
                <Link to="/settings#schedule" title="修改签到时间">
                  <CalendarClock />
                  <Schedule settings={settings.data} />
                </Link>
              </Button>
            )}
            {retryTargets.length > 0 && (
              <Button
                size="sm"
                variant="secondary"
                disabled={busy}
                onClick={() => checkin({ retryTargets })}
              >
                {`重试失败项（${retryTargets.length}）`}
              </Button>
            )}
            {participants.length > 0 && (
              <Button
                size="sm"
                disabled={busy}
                onClick={() => checkin(chosen && [chosen.id])}
              >
                {busy ? '签到中…' : chosen ? '签到这个连接' : '全部签到'}
              </Button>
            )}
          </>
        }
      />
      <ResourceFeedback error={resource.error} retry={() => void resource.reload()} />
      {data?.retryLimitReached && (
        <p className="cb-muted text-xs">失败的连接超过 500 个，请先缩小站点、连接或时间范围再重试</p>
      )}
      {accounts.data && (
        <CheckinPanel
          card={card}
          checking={checking}
          selected={account}
          onSelect={filters.setter('account')}
          onOpen={(item) => drawer.open({ detail: item.id })}
        />
      )}
      <Feed
        label="记录"
        feed={feed}
        rows={data?.items}
        total={data?.total}
        status={listStatus(resource)}
        // 只看一个连接时，每一行的名字都一样，改写日期。
        dateOf={account ? undefined : (item) => item.createdAt}
        selectedId={detail?.id}
        aside={(items, whole) => whole && <DayTotal rows={items} />}
        views={{ label: '签到结果', value: view, onChange: filters.setter('view'), items: VIEWS.map((item) => ({ ...item, count: item.id === 'failed' || item.id === 'skipped' ? counts?.[item.id] : undefined })) }}
        filters={
          <FacetFilter
            groups={[
              {
                id: 'account',
                label: '连接',
                value: account,
                onChange: filters.setter('account'),
                items: (accounts.data?.accounts ?? [])
                  .filter((item) => item.capabilities.canCheckin)
                  .map((item) => ({ key: String(item.id), ...resolveConnectionLabel(item) })),
              },
              {
                id: 'site',
                label: '站点',
                value: site,
                onChange: filters.setter('site'),
                items: (sites.data ?? [])
                  .filter((item) => item.accountCount > 0)
                  .map((item) => ({ key: String(item.id), label: item.name, translate: false })),
              },
            ]}
            controls={[
              {
                id: 'time',
                label: '时间',
                value: dateTimeRangeLabel(from, to),
                onClear: () => filters.set({ from: null, to: null }),
                control: (
                  <DateTimeRange
                    from={from ?? ''}
                    to={to ?? ''}
                    onFromChange={filters.setter('from')}
                    onToChange={filters.setter('to')}
                  />
                ),
              },
            ]}
          />
        }
        narrowed={filters.narrowed}
        onClear={filters.clear}
        empty={
          participants.length > 0 ? (
            <EmptyMessage title="还没有签到记录" state="idle" />
          ) : (
            <EmptyMessage
              title="还没有可以签到的连接"
              state="idle"
              action={
                <Button asChild>
                  <Link to="/sites?connect=any">添加连接</Link>
                </Button>
              }
            >
              用账号登录的连接可以每天自动签到
            </EmptyMessage>
          )
        }
      >
        {(item) => {
          const retryable = item.canRetry && item.status === 'failed' && latestFailures.has(item.id) ? item.accountId : null;
          return (
            <CheckinRow
              item={item}
              {...(account ? { name: formatDayLabel(item.createdAt, language), beside: '' } : identify(item))}
              busy={busy}
              waiting={retryable !== null && checking.includes(retryable)}
              open={item.id === detail?.id}
              onOpen={() => drawer.open({ detail: item.id })}
              onRetry={retryable === null ? undefined : () => retryRecord(item)}
            />
          );
        }}
      </Feed>
      <Drawers>
        {detail && (
          <CheckinDetail
            item={detail}
            name={identify(detail).name}
            history={card.rows.find((cells) => cells[0]?.account.id === detail.accountId && cells[0].account.identityRevision === detail.identityRevision)}
            onOpen={(item) => drawer.open({ detail: item.id })}
            connected={accounts.data?.accounts.some((item) => item.id === detail.accountId && item.identityRevision === detail.identityRevision) ?? false}
            busy={busy}
            onRetry={() => {
              drawer.close();
              retryRecord(detail);
            }}
            onClose={drawer.close}
          />
        )}
      </Drawers>
    </div>
  );
}
