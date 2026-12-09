import { EnumLabel } from '@/components/shared/EnumLabel';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import { useDomainResource } from '@/app/domainResources';
import { Section, Toggle, Choice } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { ResourceFeedback } from '../management/ResourceFeedback';
import { api, useOperationsAction } from './useOperations';
import { ConfirmAction } from './OperationsUi';
import type { UpdateCenterConfig } from '../../../../api';

const acceptedTaskSchema = z.object({task:z.object({id:z.string()})});
export function UpdateCenterPanel() {
  const resource = useDomainResource(['settings','tasks'], async (signal) => {
    const [status,health] = await Promise.all([api.getUpdateCenterStatus({signal}),api.getRuntimeHealth({signal})]);
    return {status,health};
  }, {pollIntervalMs:3000});
  const action = useOperationsAction(); const [draft,setDraft] = useState<UpdateCenterConfig | null>(null); const [taskId,setTaskId] = useState<string | null>(null); const [logs,setLogs] = useState<string[]>([]); const [expectedVersion,setExpectedVersion] = useState<string | null>(null); const [streamError,setStreamError] = useState('');
  const status = resource.data?.status; const config = draft ?? status?.config; const activeTaskId = taskId ?? status?.runningTask?.id ?? null;
  useEffect(() => {
    if (!activeTaskId) return;
    const controller = new AbortController(); setLogs([]); setStreamError('');
    void api.streamUpdateCenterTaskLogs(activeTaskId,{signal:controller.signal,onLog:(entry) => {if(!controller.signal.aborted && entry.message)setLogs((items) => [...items,entry.message as string].slice(-200));},onDone:() => {if(!controller.signal.aborted)void resource.reload({silent:true,dedupe:true});}}).catch(() => {if(!controller.signal.aborted)setStreamError('日志流暂不可用，继续轮询运行状态。');});
    return () => controller.abort();
  },[activeTaskId]);
  const patch = (value: Partial<UpdateCenterConfig>) => {if(config)setDraft({...config,...value});};
  const dirty = !!draft && JSON.stringify(draft) !== JSON.stringify(status?.config);
  const normalized = (value:string) => value.replace(/^v/,'');
  const verified = !!expectedVersion && !!resource.data?.health.ready && !status?.restartPending && normalized(resource.data.health.version) === normalized(expectedVersion) && normalized(status?.currentVersion ?? '') === normalized(expectedVersion) && (status?.updateState === 'healthy' || status?.updateState === 'rolled_back');
  const start = async (kind:'update'|'rollback', target:string) => {
    setExpectedVersion(target); setTaskId(null); setLogs([]);
    const result = await action.run((options) => kind === 'update' ? api.deployUpdateCenter({targetVersion:target},options) : api.rollbackUpdateCenter({targetVersion:target},options), ['settings','tasks'], '更新任务已受理，等待重启与健康检查');
    const parsed = acceptedTaskSchema.safeParse(result); if(parsed.success)setTaskId(parsed.data.task.id);
  };
  const rollbackTarget = status?.installedVersions.find((version) => version.previous)?.version;
  return <Section title="更新中心" description="当前版本来自运行进程。任务准备完成后，需等待目标版本启动并通过健康检查。"><ResourceFeedback loading={resource.loading} error={resource.error ?? action.error} notice={verified ? `目标版本 ${expectedVersion} 已运行，健康检查通过` : expectedVersion ? `目标版本 ${expectedVersion}：等待运行版本与健康检查确认` : action.notice} retry={() => void resource.reload()} />
    {status && <><div className="cb-well rounded-xl p-3 text-sm"><p>运行版本：{status.currentVersion}</p><p>可用版本：{status.latestRelease?.displayVersion ?? '尚未检查'}</p><p>状态：<EnumLabel kind="updateState" value={status.updateState} />{status.restartPending ? ' · 等待重启' : ''}</p>{status.reason && <p>{status.reason}</p>}{status.updateBlockedReason && <p>{status.updateBlockedReason}</p>}{status.lastError && <p role="alert">{status.lastError}</p>}</div>
    {config && <><Toggle label="启用更新中心" checked={config.enabled} onChange={(value) => patch({enabled:value})} /><Toggle label="自动检查更新" checked={config.autoCheck} onChange={(value) => patch({autoCheck:value})} /><Choice label="发布渠道" value={config.channel} options={[{value:'stable',label:'稳定版'},{value:'development',label:'开发版'}]} onChange={(value) => {if(value==='stable'||value==='development')patch({channel:value});}} /><div className="flex flex-wrap gap-2"><Button size="sm" disabled={action.busy || !dirty} onClick={() => void action.run((options) => api.saveUpdateCenterConfig(config,options)).then((result) => {if(result && typeof result === 'object' && 'success' in result && result.success === true)setDraft(null);})}>保存更新配置</Button><Button size="sm" variant="secondary" disabled={action.busy || dirty} onClick={() => void action.run(api.checkUpdateCenter,['settings'],'更新信息已刷新')}>检查更新</Button></div></>}
    <div className="flex flex-wrap gap-2"><ConfirmAction title="安装可用版本" busy={action.busy || dirty || !status.canUpdate || !!status.runningTask || status.restartPending} description={`将下载并安装 ${status.latestRelease?.displayVersion ?? ''}，切换期间服务会重启。确认已保存工作。`} onConfirm={async () => {if(status.latestRelease)await start('update',status.latestRelease.rawVersion);}} /><ConfirmAction title="回滚上一版本" busy={action.busy || !status.canRollback || !rollbackTarget || status.restartPending} description={`将回滚到 ${rollbackTarget ?? ''} 并重启，之后核对运行版本与健康状态。`} onConfirm={async () => {if(rollbackTarget)await start('rollback',rollbackTarget);}} /></div>
    {status.installedVersions.length > 0 && <div className="space-y-2 text-sm">{status.installedVersions.map((version) => <div key={version.version} className="flex flex-wrap items-center justify-between gap-2"><span>{version.version} {version.current ? '当前运行' : ''} {version.previous ? '上一版本' : ''}{version.switchBlockedReason && ` · ${version.switchBlockedReason}`}</span>{!version.current && <ConfirmAction title="切换到此版本" description={`切换到已安装版本 ${version.version}，服务将重启。`} busy={action.busy || !status.canRollback || !!version.switchBlockedReason || status.restartPending} onConfirm={() => start('rollback',version.version)} />}</div>)}</div>}
    </>}
    {streamError && <p className="cb-muted text-xs">{streamError}</p>}{(logs.length > 0 || status?.runningTask?.logs?.length) && <pre className="cb-well max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-xl p-3 text-xs">{(logs.length > 0 ? logs : status?.runningTask?.logs?.map((entry) => entry.message) ?? []).join('\n')}</pre>}
  </Section>;
}
