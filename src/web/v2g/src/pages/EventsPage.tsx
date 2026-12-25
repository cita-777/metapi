import { useState } from 'react';
import { Link } from 'react-router-dom';
import { CheckCheck, Download, Trash2 } from 'lucide-react';
import { EnumLabel } from '@/components/shared/EnumLabel';
import { ErrorText } from '@/components/shared/ErrorText';
import { FacetFilter } from '@/components/shared/FacetFilter';
import { Feed, useFeedState } from '@/components/shared/Feed';
import { LampNote, LineLamp } from '@/components/shared/Lamps';
import { EmptyMessage, PageHeading, listStatus } from '@/components/shared/ManagementUi';
import { RowMenu } from '@/components/shared/RowMenu';
import { Button } from '@/components/ui/button';
import { useI18n } from '@/i18n';
import { formatDateTimeLocal, formatTimeLocal } from '../../../domain/displayFormat';
import { enumOptions } from '../../../domain/enumLabels';
import { formatRecordMessage } from '../../../domain/errorMessage';
import type { EventItem } from '../../../domain/operationsContracts';
import { ResourceFeedback } from './management/ResourceFeedback';
import { eventLamp, eventMessage, eventTarget, eventTitle, isProblemEvent } from './operations/eventPresentation';
import { downloadOperationsJson } from './operations/OperationsUi';
import { api, markRead, useEvents, useOperationsAction } from './operations/useOperations';

type View = 'all' | 'unread' | 'read';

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

/** 时间线上的一条：左侧的线把同一天的灯串起来。点开看全文，同时标为已读。 */
function EventRow({ event }: { event: EventItem }) {
  const [open, setOpen] = useState(false);
  const { language, t } = useI18n();
  const problem = isProblemEvent(event);
  const rawMessage = eventMessage(event);
  const isAnnouncement = event.relatedType === 'site_announcement' || event.type === 'site_notice';
  const message = problem || isAnnouncement
    ? rawMessage
    : formatRecordMessage(rawMessage, { language, translate: t, failed: false });
  const target = eventTarget(event);
  const read = () => {
    if (!event.read) void markRead('events', event.id);
  };
  const link = target && <Link to={target.to} onClick={read}>{target.label}</Link>;
  return (
    <div className="flex items-start gap-3.5 px-3 max-sm:gap-3">
      <span className="cb-rail relative grid w-8 shrink-0 justify-items-center self-stretch pt-4">
        <LineLamp state={eventLamp(event)} />
      </span>
      <div className="min-w-0 flex-1 py-3.5">
        <button
          type="button"
          data-line-main
          aria-expanded={open}
          onClick={() => {
            setOpen((value) => !value);
            read();
          }}
          className="block w-full text-sm"
        >
          <span className={event.read ? 'cb-muted font-medium break-words' : 'font-semibold break-words'}>{eventTitle(event)}</span>
          <LampNote state={eventLamp(event)} />
          {!event.read && <span className="sr-only">，未读</span>}
          {!open && message && (
            isAnnouncement ? (
              <span translate="no" className="cb-faint mt-0.5 line-clamp-2 text-xs leading-relaxed break-words">
                {message}
              </span>
            ) : (
              <span className="cb-faint mt-0.5 line-clamp-2 text-xs leading-relaxed break-words">
                {problem ? <ErrorText error={message} /> : <span translate="no">{message}</span>}
              </span>
            )
          )}
        </button>
        {open && message && (
          isAnnouncement ? (
            <p
              translate="no"
              className="relative z-[1] mt-0.5 cursor-text text-xs leading-relaxed break-words whitespace-pre-wrap"
            >
              {message}
            </p>
          ) : (
            <p className="relative z-[1] mt-0.5 cursor-text text-xs leading-relaxed break-words whitespace-pre-wrap">
              {problem ? <ErrorText error={message} expandable /> : <span translate="no">{message}</span>}
            </p>
          )
        )}
        {open && (
          <div className="mt-2.5 flex items-center gap-3">
            {link && <Button size="xs" variant="secondary" asChild>{link}</Button>}
            <span className="cb-faint text-xs"><EnumLabel kind="eventType" value={event.type} /></span>
          </div>
        )}
      </div>
      {/* 平时不出现；触屏上点开这一条就能看到。 */}
      {!open && link && (
        <span data-quiet className="cb-reveal shrink-0 self-center max-sm:hidden pointer-coarse:hidden">
          <Button size="xs" variant="ghost" asChild>{link}</Button>
        </span>
      )}
      <time
        title={event.createdAt ? formatDateTimeLocal(event.createdAt) : undefined}
        className="cb-faint shrink-0 pt-4 text-xs tabular-nums sm:w-12 sm:text-right"
      >
        {event.createdAt && formatTimeLocal(event.createdAt)}
      </time>
    </div>
  );
}

export default function EventsPage() {
  const feed = useFeedState();
  const [view, setView] = useState<View>('all');
  const [type, setType] = useState<string | null>(null);
  const [level, setLevel] = useState<string | null>(null);
  const query = {
    q: feed.q,
    level: level ?? 'all',
    read: view === 'all' ? 'all' : String(view === 'read'),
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
                onClick={() => void action.run(api.markAllEventsRead, ['events'], '全部日志已标为已读')}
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
                          onSelect: () => void action.run((options) => api.markEventsRead(unreadIds, options), ['events'], '当前页已标为已读'),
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
                    onSelect: () => void action.run(api.clearEvents, ['events'], '程序日志已清空'),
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
          onChange: feed.filter(setView),
          items: [
            { id: 'all', label: '全部' },
            { id: 'unread', label: '未读', count: unread },
            { id: 'read', label: '已读' },
          ],
        }}
        filters={
          <FacetFilter
            groups={[
              { id: 'level', label: '级别', value: level, onChange: feed.filter(setLevel), items: LEVELS },
              { id: 'type', label: '类型', value: type, onChange: feed.filter(setType), items: TYPES },
            ]}
          />
        }
        narrowed={view !== 'all' || type !== null || level !== null}
        onClear={() => {
          setView('all');
          setType(null);
          setLevel(null);
        }}
        empty={<EmptyMessage title="还没有程序日志" state="success" />}
      >
        {(event) => <EventRow event={event} />}
      </Feed>
    </div>
  );
}
