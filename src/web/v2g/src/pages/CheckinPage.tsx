import { useI18n } from '@/i18n';
import { useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { CalendarClock } from 'lucide-react';
import { useDomainResource } from '@/app/domainResources';
import { DateTimeRange } from '@/components/shared/DateTimeRange';
import { useErrorText } from '@/components/shared/ErrorText';
import { FacetFilter } from '@/components/shared/FacetFilter';
import { Feed, useFeedState } from '@/components/shared/Feed';
import { LineLamp } from '@/components/shared/Lamps';
import { LedgerRow } from '@/components/shared/Ledger';
import { EmptyMessage, PageHeading, listStatus } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { useSidebar } from '@/components/ui/sidebar';
import { cn } from '@/lib/utils';
import type { ApiRequestOptions } from '../../../api';
import { resolveConnectionLabel, siteBeside } from '../../../domain/connectionLabel';
import { formatDateTimeLocal, formatTimeLocal } from '../../../domain/displayFormat';
import type { CheckinItem, RuntimeSettingsView } from '../../../domain/operationsContracts';
import { CheckinDetail } from './checkin/CheckinDetail';
import { CheckinPanel } from './checkin/CheckinPanel';
import { CheckinReward, checkinLamp, checksIn } from './checkin/checkinPresentation';
import { ResourceFeedback } from './management/ResourceFeedback';
import { useAccounts, useSites } from './management/resourceQueries';
import { cronLabel, readCron } from './operations/CronField';
import { api, useCheckinLogs, useOperationsAction, useRuntimeSettings } from './operations/useOperations';

const VIEWS = [
  { id: 'all', label: '全部' },
  { id: 'success', label: '成功' },
  { id: 'failed', label: '失败' },
  { id: 'skipped', label: '跳过' },
] as const;
type View = (typeof VIEWS)[number]['id'];

/** 今天的全部签到记录，从新到旧。每天签到很多次的实例最多读 500 条。 */
async function readToday(options: ApiRequestOptions): Promise<CheckinItem[]> {
  const from = new Date();
  from.setHours(0, 0, 0, 0);
  const items: CheckinItem[] = [];
  let total = 1;
  while (items.length < total && items.length < 500) {
    const page = await api.getCheckinQuery({ from: from.toISOString(), limit: 100, offset: items.length }, options);
    if (page.items.length === 0) break;
    items.push(...page.items);
    total = page.total;
  }
  return items;
}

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
      <span className="max-sm:hidden">{when}{language === 'en' && ' '}</span>自动签到
    </span>
  );
}

const localTime = (value: string) => (value ? new Date(value).toISOString() : undefined);

function CheckinRow({
  item,
  onRetry,
  onOpen,
  busy,
}: {
  item: CheckinItem;
  onRetry?: () => void;
  onOpen: () => void;
  busy: boolean;
}) {
  const { isNarrow } = useSidebar();
  const errorText = useErrorText();
  const lamp = checkinLamp(item.status);
  const name = item.accountName ?? (item.accountId == null ? '连接已移除' : `#${item.accountId}`);
  const time = item.createdAt && (
    <time title={formatDateTimeLocal(item.createdAt)} className="tabular-nums">{formatTimeLocal(item.createdAt)}</time>
  );
  // 成功时灯和奖励已经说明结果，只写没有签到的原因。
  const reason = lamp !== 'on' && item.message ? errorText(item.message) : '';
  return (
    <LedgerRow
      line={{
        name,
        avatar: <LineLamp state={lamp} />,
        subtitle: (
          <span className="flex min-w-0 gap-2.5">
            {isNarrow && time}
            {item.verificationState === 'unverified' && <span className="shrink-0 font-medium text-[var(--cb-warn)]">奖励未核实</span>}
            <span
              translate="no"
              title={reason || item.siteName || undefined}
              className={cn(
                lamp === 'error' && reason ? 'line-clamp-2 font-medium whitespace-normal text-[var(--cb-down)]' : 'truncate',
              )}
            >
              {reason || siteBeside(name, item.siteName)}
            </span>
          </span>
        ),
        cells: [
          !!onRetry && {
            id: 'retry',
            content: <Button size="xs" variant="secondary" disabled={busy} onClick={onRetry}>重试</Button>,
          },
          !isNarrow && { id: 'time', className: 'cb-faint w-12 text-right', content: time },
        ],
        value: <span className="inline-block text-sm sm:min-w-24"><CheckinReward item={item} /></span>,
        onOpen,
      }}
    />
  );
}

export default function CheckinPage() {
  const feed = useFeedState();
  const [view, setView] = useState<View>('all');
  const [account, setAccount] = useState<string | null>(null);
  const [site, setSite] = useState<string | null>(null);
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [detail, setDetail] = useState<CheckinItem | null>(null);
  const accounts = useAccounts();
  const sites = useSites();
  const settings = useRuntimeSettings();
  const today = useDomainResource(['checkin'], (signal) => readToday({ signal }), { resourceKey: 'today' });
  const action = useOperationsAction();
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
  // 只有“全部”的汇总带着每种结果的数量，切到某一种后沿用。成功的不写数量，手机上才放得下。
  const scopeKey = JSON.stringify([feed.q, account, site, from, to]);
  const counted = useRef<{ key: string; summary: NonNullable<typeof data>['summary'] }>(undefined);
  if (view === 'all' && data) counted.current = { key: scopeKey, summary: data.summary };
  const counts = counted.current?.key === scopeKey ? counted.current.summary : undefined;
  const chosen = accounts.data?.accounts.find((item) => String(item.id) === account && checksIn(item));
  const retryIds = data?.retryAccountIds ?? [];
  const participants = accounts.data?.accounts.filter(checksIn) ?? [];
  // 每个连接只在最近的那条失败记录上重试。
  const latestFailures = new Set<number>();
  for (const id of retryIds) {
    const row = data?.items.find((item) => item.accountId === id && item.status === 'failed');
    if (row) latestFailures.add(row.id);
  }
  const run = (operation: (options: ApiRequestOptions) => Promise<unknown>) =>
    void action.run(operation, ['checkin', 'accounts'], '签到已完成');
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
            {retryIds.length > 0 && (
              <Button
                size="sm"
                variant="secondary"
                disabled={action.busy}
                onClick={() => run((options) => api.triggerCheckinBatch(retryIds, options))}
              >
                {`重试失败项（${retryIds.length}）`}
              </Button>
            )}
            {participants.length > 0 && (
              <Button
                size="sm"
                disabled={action.busy}
                onClick={() => run(chosen ? (options) => api.triggerCheckin(chosen.id, options) : api.triggerCheckinAll)}
              >
                {action.busy ? '签到中…' : chosen ? '签到这个连接' : '全部签到'}
              </Button>
            )}
          </>
        }
      />
      <ResourceFeedback
        error={resource.error ?? action.error}
        notice={action.notice}
        retry={() => void resource.reload()}
      />
      {data?.retryLimitReached && (
        <p className="cb-muted text-xs">失败的连接超过 500 个，请先缩小站点、连接或时间范围再重试</p>
      )}
      {accounts.data && today.data && (
        <CheckinPanel
          accounts={accounts.data.accounts}
          records={today.data}
          selected={account}
          onSelect={feed.filter(setAccount)}
        />
      )}
      <Feed
        label="记录"
        feed={feed}
        rows={data?.items}
        total={data?.total}
        status={listStatus(resource)}
        dateOf={(item) => item.createdAt}
        twoColumns
        views={{ label: '签到结果', value: view, onChange: feed.filter(setView), items: VIEWS.map((item) => ({ ...item, count: item.id === 'failed' || item.id === 'skipped' ? counts?.[item.id] : undefined })) }}
        filters={
          <FacetFilter
            groups={[
              {
                id: 'account',
                label: '连接',
                value: account,
                onChange: feed.filter(setAccount),
                items: (accounts.data?.accounts ?? [])
                  .filter((item) => item.capabilities.canCheckin)
                  .map((item) => ({ key: String(item.id), ...resolveConnectionLabel(item) })),
              },
              {
                id: 'site',
                label: '站点',
                value: site,
                onChange: feed.filter(setSite),
                items: (sites.data ?? [])
                  .filter((item) => item.accountCount > 0)
                  .map((item) => ({ key: String(item.id), label: item.name, translate: false })),
              },
            ]}
            controls={[
              {
                id: 'time',
                label: '时间',
                value: from || to ? [from, to].map((value) => value.replace('T', ' ')).join(' – ') : null,
                onClear: () => {
                  setFrom('');
                  feed.filter(setTo)('');
                },
                control: (
                  <DateTimeRange
                    from={from}
                    to={to}
                    onFromChange={feed.filter(setFrom)}
                    onToChange={feed.filter(setTo)}
                  />
                ),
              },
            ]}
          />
        }
        narrowed={view !== 'all' || account !== null || site !== null || from !== '' || to !== ''}
        onClear={() => {
          setView('all');
          setAccount(null);
          setSite(null);
          setFrom('');
          setTo('');
        }}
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
        {(item) => (
          <CheckinRow
            item={item}
            busy={action.busy}
            onOpen={() => setDetail(item)}
            onRetry={
              item.accountId != null && latestFailures.has(item.id)
                ? () => {
                    const id = item.accountId;
                    if (id != null) run((options) => api.triggerCheckin(id, options));
                  }
                : undefined
            }
          />
        )}
      </Feed>
      {detail && (
        <CheckinDetail
          item={detail}
          connected={accounts.data?.accounts.some((item) => item.id === detail.accountId) ?? false}
          busy={action.busy}
          onRetry={() => {
            setDetail(null);
            const id = detail.accountId;
            if (id != null) run((options) => api.triggerCheckin(id, options));
          }}
          onClose={() => setDetail(null)}
        />
      )}
    </div>
  );
}
