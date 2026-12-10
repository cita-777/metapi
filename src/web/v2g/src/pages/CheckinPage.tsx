import { EnumLabel, LogStatusBadge } from '@/components/shared/EnumLabel';
import { useDeferredValue, useState } from 'react';
import { PageHeading, Choice, Stats } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { DateTimeRange } from '@/components/shared/DateTimeRange';
import { resolveConnectionLabel } from '../../../domain/connectionLabel';
import { ResourceFeedback } from './management/ResourceFeedback';
import { useAccounts, useSites } from './management/resourceQueries';
import { api, useCheckinLogs, useOperationsAction } from './operations/useOperations';
import { ConfirmAction, QueryControls, RecordGrid, RecordPagination, dateLabel } from './operations/OperationsUi';

export default function CheckinPage() {
  const [query, setQuery] = useState(''); const q = useDeferredValue(query);
  const [status, setStatus] = useState('all'); const [account, setAccount] = useState('all'); const [site, setSite] = useState('all');
  const [from, setFrom] = useState(''); const [to, setTo] = useState(''); const [offset, setOffset] = useState(0); const [limit, setLimit] = useState(30);
  const accounts = useAccounts(); const sites = useSites(); const action = useOperationsAction();
  const resource = useCheckinLogs({ q, status, accountId: account === 'all' ? undefined : Number(account), siteId: site === 'all' ? undefined : Number(site), from: from ? new Date(from).toISOString() : undefined, to: to ? new Date(to).toISOString() : undefined, offset, limit });
  const data = resource.data; const ids = data?.retryAccountIds ?? [];
  const change = (set: (value: string) => void) => (value: string) => { set(value); setOffset(0); };
  return <div className="space-y-5"><PageHeading title="签到记录" description="从服务器读取签到结果。失败重试以当前查询窗口内各账号最新结果为准，自动签到开关不影响手工触发。" action={<><ConfirmAction busy={action.busy || ids.length === 0} title={`重试失败项（${ids.length}）`} description={`将对当前窗口内最新结果为失败、身份仍匹配且可签到的 ${ids.length} 个账号重新签到。`} onConfirm={async () => { await action.run((options) => api.triggerCheckinBatch(ids, options), ['checkin', 'accounts'], '所选签到任务已完成'); }} /><ConfirmAction busy={action.busy} title="全部签到" description="对全部启用签到的可用账号执行真实签到。完成后刷新账号余额和签到记录。" onConfirm={async () => { await action.run(api.triggerCheckinAll, ['checkin', 'accounts'], '全部签到任务已完成'); }} /></>} />
    <ResourceFeedback loading={resource.loading} error={resource.error ?? action.error} notice={action.notice} retry={() => void resource.reload()} />
    {data?.retryLimitReached && <p className="cb-muted text-xs">失败重试候选超过 500 个账号，请缩小账号、站点或时间范围后继续。</p>}
    <Stats items={[{ label: '当前条件记录', value: data?.total ?? '未知' }, { label: '成功', value: data?.summary.success ?? '未知' }, { label: '失败', value: data?.summary.failed ?? '未知' }, { label: '跳过', value: data?.summary.skipped ?? '未知' }]} />
    <QueryControls q={query} setQ={change(setQuery)}><Choice label="签到状态" value={status} onChange={change(setStatus)} options={[{value:'all',label:'全部结果'},{value:'success',label:'成功'},{value:'failed',label:'失败'},{value:'skipped',label:'跳过'}]} /><Choice label="账号" value={account} onChange={change(setAccount)} options={[{value:'all',label:'全部账号'}, ...(accounts.data?.accounts ?? []).map((row) => ({value:String(row.id),...resolveConnectionLabel(row)}))]} /><Choice label="站点" value={site} onChange={change(setSite)} options={[{value:'all',label:'全部站点'}, ...(sites.data ?? []).map((row) => ({value:String(row.id),label:row.name,translate:false}))]} /></QueryControls>
    <DateTimeRange from={from} to={to} onFromChange={change(setFrom)} onToChange={change(setTo)} />
    <RecordGrid rows={data?.items ?? []} columns={[{label:'账号 / 站点',render:(row) => <><span translate={row.accountName ? 'no' : undefined}>{row.accountName ?? '原账号身份未知'}</span><p translate={row.siteName ? "no" : undefined} className="cb-faint text-xs">{row.siteName ?? '原站点未知'} · #{row.accountId}</p></>},{label:'时间',render:(row) => dateLabel(row.createdAt)},{label:'结果',render:(row) => <LogStatusBadge status={row.status} />},{label:'奖励 / 说明',render:(row) => <>{row.reward ?? '—'}<p translate="no" className="cb-muted mt-1 text-xs">{row.message}</p><p className="cb-faint text-xs"><span translate="no">{row.presetId}</span> {row.verificationState && <EnumLabel kind="verificationState" value={row.verificationState} />}</p></>},{label:'操作',render:(row) => <Button size="xs" variant="secondary" disabled={!row.canRetry || action.busy} onClick={() => void action.run((options) => api.triggerCheckin(row.accountId, options), ['checkin','accounts'])}>重新签到</Button>}]} />
    <RecordPagination offset={offset} limit={limit} total={data?.total ?? 0} setOffset={setOffset} setLimit={setLimit} />
  </div>;
}
