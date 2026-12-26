import { useEffect, useState, type ReactNode } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { CheckCheck, ExternalLink, RefreshCw, Trash2 } from 'lucide-react';
import { useDomainResource } from '@/app/domainResources';
import { FacetFilter } from '@/components/shared/FacetFilter';
import { Feed, useFeedState } from '@/components/shared/Feed';
import { LampNote, LampStatus, LineLamp, type LampState } from '@/components/shared/Lamps';
import { Editor, EmptyMessage, PageHeading, listStatus } from '@/components/shared/ManagementUi';
import { RowMenu } from '@/components/shared/RowMenu';
import { TimeAgo } from '@/components/shared/TimeAgo';
import { Button } from '@/components/ui/button';
import { useI18n } from '@/i18n';
import { cn } from '@/lib/utils';
import { generatedAnnouncementTitle } from '../../../../shared/generatedAnnouncementTitle.js';
import { useIsMobile } from '../../../components/useIsMobile';
import { announcementPreview } from '../../../domain/announcementText';
import { formatDateTimeMinuteLocal } from '../../../domain/displayFormat';
import { clearFocusParams, readFocusAnnouncementId } from '../../../domain/navigationFocus';
import type { AnnouncementItem } from '../../../domain/operationsContracts';
import { SiteAnnouncementContent } from '../../../domain/siteAnnouncementPresentation';
import { ResourceFeedback } from './management/ResourceFeedback';
import { useSites } from './management/resourceQueries';
import { api, markRead, useAnnouncements, useOperationsAction } from './operations/useOperations';

type View = 'all' | 'unread' | 'read';

const STATUSES = [
  { key: 'active', label: '有效' },
  { key: 'expired', label: '已过期' },
  { key: 'dismissed', label: '已忽略' },
];

function announcementLamp(level: string): LampState {
  if (level === 'error') return 'error';
  return level === 'warning' ? 'warn' : 'on';
}

const publishedAt = (item: AnnouncementItem) => item.upstreamCreatedAt ?? item.firstSeenAt;

/** 显示的是发布时间时，悬停可以看到什么时候读到、什么时候失效。 */
const seenTitle = (item: AnnouncementItem) =>
  [
    item.firstSeenAt && `首次发现 ${formatDateTimeMinuteLocal(item.firstSeenAt)}`,
    item.endsAt && `有效期至 ${formatDateTimeMinuteLocal(item.endsAt)}`,
  ]
    .filter(Boolean)
    .join('，') || undefined;

/** 上游给的多是接口路径，只有完整网址才能打开。 */
function SourceLink({ item }: { item: AnnouncementItem }) {
  if (!item.sourceUrl || !/^https?:\/\//i.test(item.sourceUrl)) return null;
  return (
    <Button size="sm" variant="ghost" asChild>
      <a href={item.sourceUrl} target="_blank" rel="noopener noreferrer">
        查看原文
        <ExternalLink />
      </a>
    </Button>
  );
}

/** 自动起的标题跟随界面语言，站点自己写的标题原样显示。 */
function useAnnouncementTitle() {
  const { language } = useI18n();
  return (item: AnnouncementItem) => generatedAnnouncementTitle(item)?.[language] ?? item.title;
}

/** 收件箱里的一封：灯亮着表示没读过，灯色是公告的级别。 */
function AnnouncementRow({
  item,
  siteName,
  current,
  onOpen,
}: {
  item: AnnouncementItem;
  siteName: string;
  current: boolean;
  onOpen: () => void;
}) {
  const time = publishedAt(item);
  const title = useAnnouncementTitle()(item);
  return (
    <div className="flex items-start gap-3 px-3 py-3.5">
      <span className="grid h-5 w-2 shrink-0 place-items-center">
        {!item.readAt && <LineLamp state={announcementLamp(item.level)} />}
      </span>
      <button type="button" data-line-main aria-current={current || undefined} onClick={onOpen} className="min-w-0 flex-1">
        <span className="flex items-baseline justify-between gap-3 text-xs">
          <span translate="no" className={cn('truncate', item.readAt ? 'cb-muted' : 'font-semibold')}>{siteName}</span>
          {time && <TimeAgo value={time} className="cb-faint shrink-0" />}
        </span>
        <span className={cn('mt-0.5 line-clamp-2 text-sm', item.readAt ? 'font-medium' : 'font-semibold')}>
          <span translate="no">{title}</span>
          {!item.readAt && (
            <>
              <LampNote state={announcementLamp(item.level)} />
              <span className="sr-only">，未读</span>
            </>
          )}
        </span>
        <span translate="no" className="cb-faint mt-0.5 line-clamp-2 text-xs leading-relaxed break-words">
          {announcementPreview(item.content)}
        </span>
      </button>
    </div>
  );
}

/** 宽屏右侧的阅读区。 */
function AnnouncementReader({ item, siteName, action }: { item: AnnouncementItem; siteName: string; action?: ReactNode }) {
  const time = publishedAt(item);
  const title = useAnnouncementTitle()(item);
  const lamp = announcementLamp(item.level);
  return (
    <article
      aria-label={title}
      className="cb-pane sticky top-24 max-h-[calc(100dvh-7.5rem)] overflow-y-auto overscroll-contain px-10 py-9"
    >
      <div className="flex min-h-9 items-center justify-between gap-4">
        <p className="cb-muted min-w-0 truncate text-control">
          {lamp === 'on' ? (
            <span translate="no" className="font-semibold text-[var(--cb-text)]">{siteName}</span>
          ) : (
            <LampStatus state={lamp}><span translate="no" className="font-semibold text-[var(--cb-text)]">{siteName}</span></LampStatus>
          )}
          {time && <time title={seenTitle(item)} className="cb-faint ml-3 tabular-nums">{formatDateTimeMinuteLocal(time)}</time>}
        </p>
        <div className="-mr-3 flex shrink-0 items-center">
          <SourceLink item={item} />
          {action}
        </div>
      </div>
      <h2 translate="no" className="mt-3 text-2xl leading-snug font-semibold tracking-[-0.025em] text-balance break-words">
        {title}
      </h2>
      <div translate="no" className="cb-prose mt-6 max-w-[42rem]">
        <SiteAnnouncementContent content={item.content} />
      </div>
    </article>
  );
}

export default function AnnouncementsPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const feed = useFeedState();
  const [view, setView] = useState<View>('all');
  const [site, setSite] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [openedId, setOpenedId] = useState<number | null>(null);
  const split = !useIsMobile(1279);
  const sites = useSites();
  const resource = useAnnouncements({
    q: feed.q,
    siteId: site ? Number(site) : undefined,
    read: view === 'all' ? 'all' : String(view === 'read'),
    status: status ?? 'all',
    offset: feed.offset,
    limit: feed.limit,
  });
  const action = useOperationsAction();
  const { data } = resource;
  const listed = data?.items.find((item) => item.id === openedId);
  // 从通知或搜索跳来的公告不一定在当前页，单独读取。
  const detail = useDomainResource(
    ['announcements'],
    (signal) => api.getAnnouncementDetail(openedId ?? 0, { signal }),
    { resourceKey: openedId ?? 'none', enabled: openedId !== null && data !== null && !listed },
  );
  const opened = listed ?? (detail.data?.id === openedId ? detail.data : undefined);
  const shown = opened ?? (split && openedId === null ? data?.items[0] : undefined);
  useEffect(() => {
    const focusedId = readFocusAnnouncementId(location.search);
    if (!focusedId) return;
    setOpenedId(focusedId);
    void markRead('announcements', focusedId);
    navigate({ pathname: location.pathname, search: clearFocusParams(location.search) }, { replace: true });
  }, [location.pathname, location.search, navigate]);
  const siteName = (id: number) => sites.data?.find((value) => value.id === id)?.name ?? `#${id}`;
  const narrow = <T,>(set: (value: T) => void) =>
    feed.filter<T>((value) => {
      set(value);
      setOpenedId(null);
    });
  const open = (item: AnnouncementItem) => {
    setOpenedId(item.id);
    if (!item.readAt) void markRead('announcements', item.id);
  };
  const sync = () =>
    void action.run(
      (options) => api.syncSiteAnnouncements(site ? { siteId: Number(site) } : undefined, options),
      ['announcements', 'events'],
      '公告已同步',
    );
  const unread = data?.globalUnread ?? 0;
  const unreadIds = (data?.items ?? []).filter((item) => !item.readAt).map((item) => item.id);
  const hasRecords = !!data?.total || view !== 'all' || site !== null || status !== null || feed.query !== '';
  const time = opened && publishedAt(opened);
  const titleOf = useAnnouncementTitle();
  return (
    <div className="space-y-5">
      <PageHeading
        title="站点公告"
        action={
          hasRecords && (
            <>
              {unread > 0 && (
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={action.busy}
                  onClick={() =>
                    void action.run(api.markAllSiteAnnouncementsRead, ['announcements'], '全部公告已标为已读')
                  }
                >
                  <CheckCheck />
                  全部标为已读
                </Button>
              )}
              <Button size="sm" variant="secondary" disabled={action.busy} onClick={sync}>
                <RefreshCw className={cn(action.busy && 'animate-spin motion-reduce:animate-none')} />
                同步
              </Button>
              <RowMenu
                name="站点公告"
                items={[
                  ...(unreadIds.length > 0 && unreadIds.length < unread
                    ? [
                        {
                          label: '当前页标为已读',
                          icon: <CheckCheck />,
                          disabled: action.busy,
                          onSelect: () =>
                            void action.run(
                              (options) => api.markAnnouncementsRead(unreadIds, options),
                              ['announcements'],
                              '当前页已标为已读',
                            ),
                        },
                      ]
                    : []),
                  {
                    label: '清空公告',
                    icon: <Trash2 />,
                    disabled: action.busy,
                    onSelect: () => {
                      setOpenedId(null);
                      void action.run(api.clearSiteAnnouncements, ['announcements'], '公告已清空');
                    },
                    confirm: {
                      title: '清空公告？',
                      description: '保存的公告会全部删除。上游还在展示的公告，下次同步时会重新出现。',
                      confirmLabel: '清空',
                    },
                  },
                ]}
              />
            </>
          )
        }
      />
      <ResourceFeedback
        error={resource.error ?? action.error}
        notice={action.notice}
        retry={() => void resource.reload()}
      />
      <div className={cn(shown && split && 'grid grid-cols-[minmax(20rem,25rem)_minmax(0,1fr)] items-start gap-5')}>
        <Feed
          label="公告"
          feed={feed}
          rows={data?.items}
          total={data?.total}
          status={listStatus(resource)}
          selectedId={split ? shown?.id : null}
          views={{
            label: '阅读状态',
            value: view,
            onChange: narrow(setView),
            items: [
              { id: 'all', label: '全部' },
              { id: 'unread', label: '未读', count: unread },
              { id: 'read', label: '已读' },
            ],
          }}
          filters={
            <FacetFilter
              groups={[
                {
                  id: 'site',
                  label: '站点',
                  value: site,
                  onChange: narrow(setSite),
                  items: (sites.data ?? [])
                    .filter((item) => item.accountCount > 0)
                    .map((item) => ({ key: String(item.id), label: item.name, translate: false })),
                },
                { id: 'status', label: '状态', value: status, onChange: narrow(setStatus), items: STATUSES },
              ]}
            />
          }
          narrowed={view !== 'all' || site !== null || status !== null}
          onClear={() => {
            setView('all');
            setSite(null);
            setStatus(null);
          }}
          empty={
            <EmptyMessage
              title="还没有公告"
              state="idle"
              action={
                <Button disabled={action.busy} onClick={sync}>
                  {action.busy ? '同步中…' : '同步公告'}
                </Button>
              }
            />
          }
        >
          {(item) => (
            <AnnouncementRow
              item={item}
              siteName={siteName(item.siteId)}
              current={split && item.id === shown?.id}
              onOpen={() => open(item)}
            />
          )}
        </Feed>
        {split && shown && (
          <AnnouncementReader
            key={shown.id}
            item={shown}
            siteName={siteName(shown.siteId)}
            action={
              !shown.readAt && (
                <Button size="sm" variant="ghost" onClick={() => void markRead('announcements', shown.id)}>
                  标为已读
                </Button>
              )
            }
          />
        )}
      </div>
      {openedId !== null && !opened && (
        <ResourceFeedback loading={detail.loading} error={detail.error} retry={() => void detail.reload()} />
      )}
      {!split && opened && (
        <Editor
          title={titleOf(opened)}
          description={
            <>
              <span translate="no">{siteName(opened.siteId)}</span>
              {time && <span className="ml-3 tabular-nums">{formatDateTimeMinuteLocal(time)}</span>}
            </>
          }
          footer={<SourceLink item={opened} />}
          onClose={() => setOpenedId(null)}
        >
          <div translate="no" className="cb-prose">
            <SiteAnnouncementContent content={opened.content} />
          </div>
        </Editor>
      )}
    </div>
  );
}
