import { enumOptions, resolveEnumLabel } from '../../../domain/enumLabels';
import { EnumLabel } from '@/components/shared/EnumLabel';
import { announcementPlainText } from '../../../domain/announcementText';
import { useDeferredValue, useState } from 'react';
import { Link } from 'react-router-dom';
import { buildEventNavigationPath } from '../../../domain/navigationFocus';
import { PageHeading, Choice, Stats } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/primitives';
import { ResourceFeedback } from './management/ResourceFeedback';
import { api, useEvents, useOperationsAction } from './operations/useOperations';
import { ConfirmAction, QueryControls, RecordGrid, RecordPagination, dateLabel, downloadOperationsJson } from './operations/OperationsUi';

export default function EventsPage() {
  const [query, setQuery] = useState(''); const q = useDeferredValue(query); const [level, setLevel] = useState('all'); const [read, setRead] = useState('all'); const [type, setType] = useState('all');
  const [offset, setOffset] = useState(0); const [limit, setLimit] = useState(30);
  const resource = useEvents({ q, level, read, type: type === 'all' ? undefined : type, offset, limit }); const action = useOperationsAction(); const data = resource.data;
  const change = (set: (value: string) => void) => (value: string) => { set(value); setOffset(0); };
  return <div className="space-y-5"><PageHeading title="程序日志" description="查看任务、健康、通知与系统事件。筛选总数与列表使用相同查询条件。" action={<><Button size="sm" variant="secondary" disabled={!data} onClick={() => downloadOperationsJson('metapi-events-current-page', { filters: { q, level, read, type }, offset, limit, items: data?.items })}>导出当前页</Button><Button size="sm" disabled={action.busy || !data?.items.length} onClick={() => void action.run((options) => api.markEventsRead(data?.items.map((row) => row.id) ?? [], options), ['events'])}>当前页已读</Button></>} />
    <ResourceFeedback loading={resource.loading} error={resource.error ?? action.error} notice={action.notice} retry={() => void resource.reload()} />
    <Stats items={[{label:'当前条件事件',value:data?.total ?? '未知'},{label:'全局未读',value:data?.globalUnread ?? '未知'}]} />
    <QueryControls q={query} setQ={change(setQuery)}><Choice label="日志级别" value={level} onChange={change(setLevel)} options={[{value:'all',label:'全部级别'},...enumOptions('eventLevel', ['info','warning','error'])]} /><Choice label="阅读状态" value={read} onChange={change(setRead)} options={[{value:'all',label:'全部记录'},{value:'false',label:'仅未读'},{value:'true',label:'已读'}]} /><Choice label="事件类型" value={type} onChange={change(setType)} options={[{value:'all',label:'全部类型'}, ...enumOptions('eventType', ['checkin','balance','proxy','status','token','maintenance','site_notice','site-announcements-sync'])]} /></QueryControls>
    <RecordGrid rows={data?.items ?? []} columns={[{label:'事件',render:(row) => <><p translate="no" className="font-semibold">{row.title}</p><p translate="no" className="cb-muted mt-1 whitespace-pre-wrap text-xs leading-relaxed">{row.relatedType === 'site_announcement' || row.type === 'site_notice' ? announcementPlainText(row.message) : row.message}</p></>},{label:'级别 / 类型',render:(row) => <><Badge variant={resolveEnumLabel('eventLevel', row.level).tone}><EnumLabel kind="eventLevel" value={row.level} /></Badge><p className="cb-faint mt-1 text-xs"><EnumLabel kind="eventType" value={row.type} /></p></>},{label:'时间',render:(row) => dateLabel(row.createdAt)},{label:'相关资源',render:(row) => <Link className="text-[var(--cb-primary-ink)] underline underline-offset-4" to={buildEventNavigationPath(row)}>查看相关资源</Link>},{label:'阅读状态',render:(row) => <Button size="xs" variant="ghost" disabled={!!row.read || action.busy} onClick={() => void action.run((options) => api.markEventsRead([row.id], options), ['events'])}>{row.read ? '已读' : '标记已读'}</Button>}]} />
    <RecordPagination offset={offset} limit={limit} total={data?.total ?? 0} setOffset={setOffset} setLimit={setLimit} />
    <div className="flex flex-wrap gap-2"><ConfirmAction title="全部事件已读" description="将全库全部事件设为已读，包括当前筛选之外的记录。" busy={action.busy} onConfirm={async () => { await action.run(api.markAllEventsRead, ['events']); }} /><ConfirmAction title="清空程序日志" description="永久删除全部程序事件，当前筛选不会限制删除范围。" busy={action.busy} onConfirm={async () => { await action.run(api.clearEvents, ['events']); }} /></div>
  </div>;
}
