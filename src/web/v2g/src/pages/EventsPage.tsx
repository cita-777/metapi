import { useState } from 'react';
import { Link } from 'react-router-dom';
import { CheckCheck, Download, Trash2 } from 'lucide-react';
import { EnumLabel } from '@/components/shared/EnumLabel';
import { useFilters } from '@/components/shared/address';
import { ErrorText } from '@/components/shared/ErrorText';
import { FacetFilter } from '@/components/shared/FacetFilter';
import { Feed, useFeedState } from '@/components/shared/Feed';
import { LampNote, LineLamp } from '@/components/shared/Lamps';
import { EmptyMessage, PageHeading, listStatus } from '@/components/shared/ManagementUi';
import { RowMenu } from '@/components/shared/RowMenu';
import { RowTime } from '@/components/shared/RowTime';
import { Unfold } from '@/components/shared/Unfold';
import { Button } from '@/components/ui/button';
import { useI18n } from '@/i18n';
import { cn } from '@/lib/utils';
import { enumOptions } from '../../../domain/enumLabels';
import { formatRecordMessage } from '../../../domain/errorMessage';
import type { EventItem } from '../../../domain/operationsContracts';
import { ResourceFeedback } from './management/ResourceFeedback';
import { eventLamp, eventMessage, eventTarget, eventTitle, isProblemEvent } from './operations/eventPresentation';
import { downloadOperationsJson } from './operations/OperationsUi';
import { api, markRead, useEvents, useOperationsAction } from './operations/useOperations';

const FILTERS = { view: ['all', 'unread', 'read'], type: null, level: [null, 'error', 'warning', 'info'] } as const;

const LEVELS = enumOptions('eventLevel', ['error', 'warning', 'info']).map((item) => ({ key: item.value, label: item.label }));

const TYPES = enumOptions('eventType', [
  'checkin',
  'balance',
  'proxy',
  'status',
  'token',
  'maintenance',
  'site_notice',
  'site-announcements-sync',
]).map((item) => ({ key: item.value, label: item.label }));

/** 一件事占一行：什么时候、出了什么事、说明。点开后说明在原处写全，下面是相关的页面，同时标为已读。 */
function EventRow({ event }: { event: EventItem }) {
  const [open, setOpen] = useState(false);
  const { language, t } = useI18n();
  const problem = isProblemEvent(event);
  const rawMessage = eventMessage(event);
  const isAnnouncement = event.relatedType === 'site_announcement' || event.type === 'site_notice';
  const message = problem || isAnnouncement
    ? rawMessage
    : formatRecordMessage(rawMessage, { language, translate: t, failed: false });
  const title = eventTitle(event);
  const target = eventTarget(event);
  const read = () => {
    if (!event.read) void markRead('events', event.id);
  };
  const link = target && <Link to={target.to} onClick={read}>{target.label}</Link>;
  return (
    <div className="cb-event cb-story">
      <RowTime value={event.createdAt} always className="[grid-area:time]" />
      <span className="grid h-5 place-items-center [grid-area:mark]"><LineLamp state={eventLamp(event)} /></span>
      <button
        type="button"
        data-line-main
        aria-expanded={open}
        onClick={() => {
          setOpen((value) => !value);
          read();
        }}
        className={cn('flex min-w-0 text-sm [grid-area:title]', event.read ? 'cb-muted font-medium' : 'font-semibold')}
      >
        <span title={title} className={open ? 'break-words' : 'truncate'}>{title}</span>
        <LampNote state={eventLamp(event)} />
        {!event.read && <span className="sr-only">，未读</span>}
      </button>
      <Unfold open={open} className={cn('[grid-area:note]', event.read ? 'cb-faint' : 'cb-muted')}>
        {message && (
          <p
            translate={isAnnouncement || !problem ? 'no' : undefined}
            className={open ? 'relative z-[1] w-fit max-w-[46rem] cursor-text break-words whitespace-pre-wrap text-[var(--cb-text)]' : 'truncate'}
          >
            {problem && !isAnnouncement ? <ErrorText error={message} expandable={open} /> : message}
          </p>
        )}
        {open && (
          <p className="flex items-center gap-3 pt-2 pb-1">
            {link && <Button size="xs" variant="secondary" asChild>{link}</Button>}
            <span className="cb-faint"><EnumLabel kind="eventType" value={event.type} /></span>
          </p>
        )}
      </Unfold>
      {/* 平时不出现；触屏上点开这一条就能看到。 */}
      {!open && link && (
        <span data-quiet className="cb-reveal flex h-5 items-center [grid-area:end] max-sm:hidden pointer-coarse:hidden">
          <Button size="xs" variant="ghost" asChild>{link}</Button>
        </span>
      )}
    </div>
  );
}

export default function EventsPage() {
  const feed = useFeedState();
  const filters = useFilters(FILTERS);
  const { view, type, level } = filters.values;
  const query: Parameters<typeof useEvents>[0] = {
    q: feed.q,
    level: level ?? 'all',
    read: view === 'all' ? undefined : view === 'read',
    type: type ?? undefined,
    offset: feed.offset,
    limit: feed.limit,
  };
  const resource = useEvents(query);
  const action = useOperationsAction();
  const { data } = resource;
  const unread = data?.globalUnread ?? 0;
  const unreadIds = (data?.items ?? []).filter((event) => !event.read).map((event) => event.id);
  return (
    <div className="space-y-5">
      <PageHeading
        title="程序日志"
        action={
          <>
            {unread > 0 && (
              <Button
                size="sm"
                variant="secondary"
                disabled={action.busy}
                onClick={() => void action.run((options) => api.markAllRecordsRead('events', options), ['events'], '全部日志已标为已读')}
              >
                <CheckCheck />
                全部标为已读
              </Button>
            )}
            {!!data?.total && (
              <RowMenu
                name="程序日志"
                items={[
                  ...(unreadIds.length > 0 && unreadIds.length < unread
                    ? [
                        {
                          label: '当前页标为已读',
                          icon: <CheckCheck />,
                          disabled: action.busy,
                          onSelect: () => void action.run((options) => api.markRecordsRead('events', unreadIds, options), ['events'], '当前页已标为已读'),
                        },
                      ]
                    : []),
                  {
                    label: '导出当前页',
                    icon: <Download />,
                    onSelect: () => downloadOperationsJson('metapi-events-current-page', { ...query, items: data.items }),
                  },
                  {
                    label: '清空日志',
                    icon: <Trash2 />,
                    disabled: action.busy,
                    onSelect: () => void action.run((options) => api.clearRecords('events', options), ['events'], '程序日志已清空'),
                    confirm: {
                      title: '清空程序日志？',
                      description: '所有程序日志都会删除，包括当前筛选之外的，删除后无法恢复。',
                      confirmLabel: '清空',
                    },
                  },
                ]}
              />
            )}
          </>
        }
      />
      <ResourceFeedback
        error={resource.error ?? action.error}
        notice={action.notice}
        retry={() => void resource.reload()}
      />
      <Feed
        label="日志"
        feed={feed}
        rows={data?.items}
        total={data?.total}
        status={listStatus(resource)}
        dateOf={(event) => event.createdAt}
        views={{
          label: '日志范围',
          value: view,
          onChange: filters.setter('view'),
          items: [
            { id: 'all', label: '全部' },
            { id: 'unread', label: '未读', count: unread },
            { id: 'read', label: '已读' },
          ],
        }}
        filters={
          <FacetFilter
            groups={[
              { id: 'level', label: '级别', value: level, onChange: filters.setter('level'), items: LEVELS },
              { id: 'type', label: '类型', value: type, onChange: filters.setter('type'), items: TYPES },
            ]}
          />
        }
        narrowed={filters.narrowed}
        onClear={filters.clear}
        empty={<EmptyMessage title="还没有程序日志" state="success" />}
      >
        {(event) => <EventRow event={event} />}
      </Feed>
    </div>
  );
}
