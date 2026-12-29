import { getAuthSession } from '../../../authSession';
import { announcementSyncResultSchema } from '../../../../shared/adminDataContract.js';
import { parseContract } from '../../../domain/operationsContracts';
import { ZOD_RESPONSE_ERROR_MESSAGE } from '../../../domain/errorMessage';
import { useEffect, useRef } from 'react';
import { CheckCheck, ExternalLink, RefreshCw, Trash2 } from 'lucide-react';
import { useDomainResource } from '@/app/domainResources';
import { Drawers } from '@/components/shared/Drawers';
import { readId, useDrawerAddress, useFilters } from '@/components/shared/address';
import { FacetFilter } from '@/components/shared/FacetFilter';
import { Feed, useFeedState } from '@/components/shared/Feed';
import { LampNote, LampStatus, LineLamp, type LampState } from '@/components/shared/Lamps';
import { Editor, EmptyMessage, PageHeading, listStatus } from '@/components/shared/ManagementUi';
import { RowMenu } from '@/components/shared/RowMenu';
import { RowTime } from '@/components/shared/RowTime';
import { Button } from '@/components/ui/button';
import { useI18n } from '@/i18n';
import { cn } from '@/lib/utils';
import { generatedAnnouncementTitle } from '../../../../shared/generatedAnnouncementTitle.js';
import { announcementPreview } from '../../../domain/announcementText';
import { formatDateTimeMinuteLocal } from '../../../domain/displayFormat';
import type { AnnouncementItem } from '../../../domain/operationsContracts';
import { SiteAnnouncementContent } from '../../../domain/siteAnnouncementPresentation';
import { ResourceFeedback } from './management/ResourceFeedback';
import { useSites } from './management/resourceQueries';
import { api, markRead, useAnnouncements, useOperationsAction } from './operations/useOperations';

const FILTERS = {
  view: ['all', 'unread', 'read'],
  site: readId,
  status: [null, 'active', 'expired', 'dismissed'],
} as const;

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

/** 一封公告：标题在前，后面是哪个站点发的、开头几句。没读过的标题加粗，灯亮着，灯色是公告的级别。 */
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
  const title = useAnnouncementTitle()(item);
  return (
    <button
      type="button"
      data-line-main
      data-record="announcement"
      aria-current={current || undefined}
      onClick={onOpen}
      className="cb-event cb-letter"
    >
      <RowTime value={publishedAt(item)} always className="[grid-area:time]" />
      <span className="grid justify-items-center [grid-area:mark]"><LineLamp state={item.readAt ? 'off' : announcementLamp(item.level)} /></span>
      <span className={cn('flex min-w-0 text-sm [grid-area:title]', item.readAt ? 'cb-muted font-medium' : 'font-semibold')}>
        <span translate="no" title={title} className="truncate">{title}</span>
        {!item.readAt && (
          <>
            <LampNote state={announcementLamp(item.level)} />
            <span className="sr-only">，未读</span>
          </>
        )}
      </span>
      <span translate="no" title={siteName} className="cb-muted truncate [grid-area:from]">{siteName}</span>
      <span translate="no" className="cb-faint truncate [grid-area:note]">{announcementPreview(item.content)}</span>
    </button>
  );
}

export default function AnnouncementsPage() {
  const feed = useFeedState();
  const filters = useFilters(FILTERS);
  const { view, site, status } = filters.values;
  // 通知和搜索的链接用 focusAnnouncementId 指定打开哪一条。
  const { params, isOpen, open, close } = useDrawerAddress(['detail', 'focusAnnouncementId']);
  const linkedId = readId(params.get('focusAnnouncementId') ?? '');
  const openedId = isOpen ? Number(readId(params.get('detail') ?? '') ?? linkedId) || null : null;
  const sites = useSites();
  const resource = useAnnouncements({
    q: feed.q,
    siteId: site ? Number(site) : undefined,
    read: view === 'all' ? undefined : view === 'read',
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
  const current = getAuthSession().generation + '/' + openedId;
  const marked = useRef<string | null>(null);
  useEffect(() => {
    // 标记会刷新列表，未读筛选下还可能改用详情接口。同一次打开只发送一次。
    if (marked.current !== current) marked.current = null;
    if (!opened || opened.readAt || marked.current === current) return;
    marked.current = current;
    void markRead('announcements', opened.id);
  }, [opened, current]);
  const siteName = (id: number) => sites.data?.find((value) => value.id === id)?.name ?? `#${id}`;
  const narrow = (name: keyof typeof FILTERS) => (value: string | null) => {
    filters.setter(name)(value);
    close();
  };
  const sync = () =>
    void action.run(
      async (options, say, wait) => {
        const { taskId } = await api.syncSiteAnnouncements(site ? { siteId: Number(site) } : {}, options);
        say('任务已开始，正在等待结果…');
        const result = parseContract(announcementSyncResultSchema, await wait(taskId), ZOD_RESPONSE_ERROR_MESSAGE);
        // 任务订阅已经提示了部分完成的原因，不能再显示整次同步成功。
        if (result.warning) return { message: '' };
        if (result.failed || result.notificationFailures || result.unsupported || !result.scannedSites) {
          return { success: false, message: '部分操作未完成，请查看结果' };
        }
        return { message: '公告已同步' };
      },
      ['announcements', 'events'],
    );
  const unread = data?.globalUnread ?? 0;
  const unreadIds = (data?.items ?? []).filter((item) => !item.readAt).map((item) => item.id);
  const hasRecords = !!data?.total || filters.narrowed || feed.query !== '';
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
                    void action.run((options) => api.markAllRecordsRead('announcements', options), ['announcements'], '全部公告已标为已读')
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
                              (options) => api.markRecordsRead('announcements', unreadIds, options),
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
                      close();
                      void action.run((options) => api.clearRecords('announcements', options), ['announcements'], '公告已清空');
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
      <Feed
        label="公告"
        feed={feed}
        rows={data?.items}
        total={data?.total}
        status={listStatus(resource)}
        dateOf={publishedAt}
        selectedId={opened?.id}
        views={{
          label: '阅读状态',
          value: view,
          onChange: narrow('view'),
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
                onChange: narrow('site'),
                items: (sites.data ?? [])
                  .filter((item) => item.accountCount > 0)
                  .map((item) => ({ key: String(item.id), label: item.name, translate: false })),
              },
              { id: 'status', label: '状态', value: status, onChange: narrow('status'), items: STATUSES },
            ]}
          />
        }
        narrowed={filters.narrowed}
        onClear={filters.clear}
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
            current={item.id === opened?.id}
            onOpen={() => open({ detail: item.id, focusAnnouncementId: null })}
          />
        )}
      </Feed>
      {openedId !== null && !opened && (
        <ResourceFeedback loading={detail.loading} error={detail.error} retry={() => void detail.reload()} />
      )}
      <Drawers>
        {opened && (
          <Editor
            title={titleOf(opened)}
            description={
              <>
                <LampStatus state={announcementLamp(opened.level)}><span translate="no">{siteName(opened.siteId)}</span></LampStatus>
                {time && <time title={seenTitle(opened)} className="ml-3 tabular-nums">{formatDateTimeMinuteLocal(time)}</time>}
              </>
            }
            footer={<SourceLink item={opened} />}
            onClose={close}
          >
            <div translate="no" className="cb-prose">
              <SiteAnnouncementContent content={opened.content} />
            </div>
          </Editor>
        )}
      </Drawers>
    </div>
  );
}
