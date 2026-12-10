import { useDeferredValue, useState, useEffect } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useDomainResource } from '@/app/domainResources';
import { readFocusAnnouncementId, clearFocusParams } from '../../../domain/navigationFocus';
import { PageHeading, Choice, Stats, Editor } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/primitives';
import { renderSiteAnnouncementHtml } from '../../../domain/siteAnnouncementPresentation';
import { ResourceFeedback } from './management/ResourceFeedback';
import { useSites } from './management/resourceQueries';
import { api, useAnnouncements, useOperationsAction } from './operations/useOperations';
import { ConfirmAction, QueryControls, RecordGrid, RecordPagination, dateLabel } from './operations/OperationsUi';

export default function AnnouncementsPage() {
  const location = useLocation(); const navigate = useNavigate();
  const [query, setQuery] = useState(''); const q = useDeferredValue(query); const [site, setSite] = useState('all'); const [read, setRead] = useState('all'); const [status, setStatus] = useState('all');
  const [offset, setOffset] = useState(0); const [limit, setLimit] = useState(30); const [openedId, setOpenedId] = useState<number | null>(null);
  const sites = useSites(); const resource = useAnnouncements({ q, siteId: site === 'all' ? undefined : Number(site), read, status, offset, limit }); const action = useOperationsAction(); const data = resource.data;
  const detail = useDomainResource(['announcements'], (signal) => api.getAnnouncementDetail(openedId ?? 0,{signal}),{resourceKey:openedId ?? 'none',enabled:openedId !== null});
  const opened = detail.data;
  useEffect(() => {
    const focusedId = readFocusAnnouncementId(location.search);
    if (!focusedId) return;
    setOpenedId(focusedId);
    navigate({pathname:location.pathname,search:clearFocusParams(location.search)},{replace:true});
  },[location.pathname,location.search,navigate]);
 const change = (set: (value: string) => void) => (value: string) => { set(value); setOffset(0); setOpenedId(null); };
  return <div className="space-y-5"><PageHeading title="站点公告" description="读取上游公告并保留首次发现时间。正文经过净化，已读状态保存在服务器。" action={<><Button size="sm" variant="secondary" disabled={action.busy} onClick={() => void action.run((options) => api.syncSiteAnnouncements(site === 'all' ? undefined : {siteId:Number(site)}, options), ['announcements','events'], '公告同步任务已完成')}>同步{site === 'all' ? '全部站点' : '当前站点'}</Button><Button size="sm" disabled={action.busy || !data?.items.length} onClick={() => void action.run((options) => api.markAnnouncementsRead(data?.items.map((row) => row.id) ?? [], options), ['announcements'])}>当前页已读</Button></>} />
    <ResourceFeedback loading={resource.loading} error={resource.error ?? action.error} notice={action.notice} retry={() => void resource.reload()} />
    <Stats items={[{label:'当前条件公告',value:data?.total ?? '未知'},{label:'全局未读',value:data?.globalUnread ?? '未知'}]} />
    <QueryControls q={query} setQ={change(setQuery)}><Choice label="站点" value={site} onChange={change(setSite)} options={[{value:'all',label:'全部站点'},...(sites.data ?? []).map((row) => ({value:String(row.id),label:row.name,translate:false}))]} /><Choice label="阅读状态" value={read} onChange={change(setRead)} options={[{value:'all',label:'全部阅读状态'},{value:'false',label:'仅未读'},{value:'true',label:'已读'}]} /><Choice label="公告状态" value={status} onChange={change(setStatus)} options={[{value:'all',label:'全部状态'},{value:'active',label:'有效'},{value:'expired',label:'已过期'},{value:'dismissed',label:'已忽略'}]} /></QueryControls>
    <RecordGrid rows={data?.items ?? []} columns={[{label:'公告',render:(row) => <button className="text-left font-semibold text-[var(--cb-primary-ink)] underline underline-offset-4" onClick={() => { setOpenedId(row.id); if (!row.readAt) void action.run((options) => api.markAnnouncementsRead([row.id], options), ['announcements']); }}><span translate="no">{row.title}</span></button>},{label:'站点 / 状态',render:(row) => <><span translate="no">{sites.data?.find((value) => value.id === row.siteId)?.name ?? `#${row.siteId}`}</span><p><Badge variant={row.readAt ? 'secondary' : 'default'}>{row.readAt ? '已读' : '未读'}</Badge></p></>},{label:'上游发布时间',render:(row) => dateLabel(row.upstreamCreatedAt)},{label:'首次发现',render:(row) => dateLabel(row.firstSeenAt)}]} />
    <RecordPagination offset={offset} limit={limit} total={data?.total ?? 0} setOffset={setOffset} setLimit={setLimit} />
    <div className="flex flex-wrap gap-2"><ConfirmAction title="全部公告已读" description="将全库全部公告设为已读，包括搜索和分页范围之外的记录。" busy={action.busy} onConfirm={async () => { await action.run(api.markAllSiteAnnouncementsRead, ['announcements']); }} /><ConfirmAction title="清空公告" description="删除全部已保存的公告。下一次同步可能重新发现上游公告。" busy={action.busy} onConfirm={async () => { await action.run(api.clearSiteAnnouncements, ['announcements']); setOpenedId(null); }} /></div>
    {openedId !== null && !opened && <ResourceFeedback loading={detail.loading} error={detail.error} retry={() => void detail.reload()} />}
    {opened && <Editor title="公告详情" onClose={() => setOpenedId(null)}><h2 translate="no" className="text-lg font-semibold">{opened.title}</h2><div className="cb-muted text-xs">上游发布：{dateLabel(opened.upstreamCreatedAt)} · 首次发现：{dateLabel(opened.firstSeenAt)}</div><div translate="no" className="prose max-w-none break-words dark:prose-invert [&_img]:max-w-full [&_table]:block [&_table]:overflow-auto" dangerouslySetInnerHTML={{__html:renderSiteAnnouncementHtml(opened.content)}} /></Editor>}
  </div>;
}
