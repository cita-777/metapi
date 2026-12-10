import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/controls';
import { Textarea } from '@/components/ui/primitives';
import { Toggle, Choice, Section } from '@/components/shared/ManagementUi';
import { runtimeSettingsPatchSchema, type RuntimeSettingsView } from '../../../../domain/operationsContracts';
import type { RuntimeSettingsPayload } from '../../../../api';
import { ResourceFeedback } from '../management/ResourceFeedback';
import { api, useOperationsAction } from './useOperations';

export type SettingsField = { key: keyof RuntimeSettingsPayload; label: string; kind?: 'boolean' | 'number' | 'list' | 'json' | 'secret'; hint?: string; min?: number; max?: number; options?: Array<{value:string;label:string}> };
export function settingsFieldRevision(initial: RuntimeSettingsView, fields: SettingsField[]) {
  return JSON.stringify(fields.map((field) => Object.entries(initial).find(([key]) => key === (field.kind === 'secret' ? `${field.key}Masked` : field.key))?.[1]));
}
export function SettingsFields({ initial, fields, title, description, afterSave }: { initial: RuntimeSettingsView; fields: SettingsField[]; title: string; description?: string; afterSave?: () => Promise<void> }) {
  const action = useOperationsAction(); const [error, setError] = useState('');
  const starting = Object.fromEntries(fields.map((field) => {
    if (field.kind === 'secret') return [field.key, ''];
    const value = Object.entries(initial).find(([key]) => key === field.key)?.[1];
    return [field.key, field.kind === 'json' ? JSON.stringify(value, null, 2) : field.kind === 'list' && Array.isArray(value) ? value.join('\n') : value];
  }));
  const [draft, setDraft] = useState<Record<string, unknown>>(starting); const [clearSecrets, setClearSecrets] = useState<string[]>([]);
  const set = (key: string, value: unknown) => setDraft((current) => ({...current,[key]:value}));
  const save = async (testAfter = false) => {
    try {
      setError('');
      const changed = Object.fromEntries(fields.filter((field) => draft[field.key] !== starting[field.key]).map((field) => {
        const value = draft[field.key];
        if (field.kind === 'json') return [field.key, JSON.parse(String(value)) as unknown];
        if (field.kind === 'list') return [field.key, String(value).split(/\r?\n|,/).map((item) => item.trim()).filter(Boolean)];
        return [field.key, value];
      }));
      const payload = runtimeSettingsPatchSchema.parse({...changed,...(clearSecrets.length ? {clearSecrets} : {})});
      const result = await action.run((options) => api.updateOperationsSettings(payload, options), ['settings']);
      if (result && typeof result === 'object' && 'success' in result && result.success === true) {
        if (testAfter) await afterSave?.();
        setClearSecrets([]); setDraft((current) => Object.fromEntries(Object.entries(current).map(([key,value]) => [key,fields.some((field) => field.key === key && field.kind === 'secret') ? '' : value])));
      }
    } catch (failure) { setError(failure instanceof Error ? failure.message : '设置格式无效'); }
  };
  return <Section title={title} description={description}><form className="space-y-5" onSubmit={(event) => {event.preventDefault();void save();}}><div className="grid gap-4 sm:grid-cols-2">{fields.map((field) => <div key={field.key} className="grid min-w-0 gap-2 text-sm"><p className="font-medium">{field.label}</p>{field.hint && <p className="cb-faint text-xs leading-relaxed">{field.hint}</p>}
    {field.kind === 'boolean' ? <Toggle label={field.label} checked={draft[field.key] === true} onChange={(value) => set(field.key,value)} /> : field.options ? <Choice label={field.label} value={String(draft[field.key] ?? '')} options={field.options} onChange={(value) => set(field.key,value)} /> : field.kind === 'list' || field.kind === 'json' ? <Textarea aria-label={field.label} rows={field.kind === 'json' ? 6 : 3} value={String(draft[field.key] ?? '')} onChange={(event) => set(field.key,event.target.value)} className="font-mono text-xs" /> : <Input aria-label={field.label} type={field.kind === 'number' ? 'number' : field.kind === 'secret' ? 'password' : 'text'} step="any" min={field.min} max={field.max} autoComplete={field.kind === 'secret' ? 'new-password' : undefined} value={String(draft[field.key] ?? '')} onChange={(event) => set(field.key,field.kind === 'number' ? Number(event.target.value) : event.target.value)} />}
    {field.kind === 'secret' && <><p className="cb-faint text-xs">已保存：{String(Object.entries(initial).find(([key]) => key === `${field.key}Masked`)?.[1] || '未配置')}；留空保留</p>{field.key !== 'proxyToken' && <Toggle label="清除已保存凭据" checked={clearSecrets.includes(field.key)} onChange={(value) => setClearSecrets((keys) => value ? [...keys,field.key] : keys.filter((key) => key !== field.key))} />}</>}
  </div>)}</div><ResourceFeedback error={error || action.error} notice={action.notice} /><div className="flex justify-end gap-2">{afterSave && <Button type="button" variant="secondary" disabled={action.busy} onClick={() => void save(true)}>保存后测试</Button>}<Button disabled={action.busy} type="submit">{action.busy ? '保存中…' : `保存${title}`}</Button></div></form></Section>;
}

export const generalFields: SettingsField[] = [{key:'workspaceName',label:'工作区名称'},{key:'logCleanupRetentionDays',label:'日志保留天数',kind:'number',min:1,max:3650},{key:'logCleanupUsageLogsEnabled',label:'自动清理使用日志',kind:'boolean'},{key:'logCleanupProgramLogsEnabled',label:'自动清理程序日志',kind:'boolean'},{key:'logCleanupCron',label:'日志清理 Cron'}];
export const requestFields: SettingsField[] = [
  {key:'defaultRoutePreset',label:'新建路由默认偏好',options:[{value:'balanced',label:'均衡'},{value:'stable',label:'稳定优先'},{value:'cost',label:'成本优先'}],hint:'仅影响之后创建的路由。成本优先保留健康、优先级与负载约束。'},
  {key:'proxyRequestTimeoutSec',label:'请求总超时（秒）',kind:'number',min:0,max:600,hint:'0 不限；启用后为 5–600 秒，覆盖排队、重试和完整流。'},
  {key:'proxyMaxChannelAttempts',label:'最大通道尝试数',kind:'number',min:1,hint:'1 表示不切换通道重试。附加重试次数 = 尝试数 − 1；同通道协议回退独立。'},
  {key:'proxyGlobalConcurrencyLimit',label:'全局并发上限',kind:'number',min:0,max:1000,hint:'0 不限；每个后端进程独立计数。'},
  {key:'proxyFirstByteTimeoutSec',label:'首字超时（秒）',kind:'number',min:0}, {key:'proxySessionChannelConcurrencyLimit',label:'Session 通道并发上限',kind:'number',min:0}, {key:'proxySessionChannelQueueWaitMs',label:'Session 排队等待（毫秒）',kind:'number',min:0},
  {key:'routingFallbackUnitCost',label:'缺少价格时的默认单价',kind:'number',min:0}, {key:'tokenRouterFailureCooldownMaxSec',label:'通道失败冷却上限（秒）',kind:'number',min:1},
  {key:'routingWeights',label:'高级全局路由权重（JSON）',kind:'json',hint:'显式修改将影响沿用全局权重的现有路由。'},
  {key:'codexUpstreamWebsocketEnabled',label:'Codex 上游 WebSocket',kind:'boolean'}, {key:'responsesCompactFallbackToResponsesEnabled',label:'Compact 回退到 Responses',kind:'boolean'}, {key:'disableCrossProtocolFallback',label:'禁止跨协议回退',kind:'boolean'},
];
export const scheduleFields: SettingsField[] = [{key:'checkinEnabled',label:'全局自动签到',kind:'boolean'}, {key:'checkinScheduleMode',label:'调度方式',options:[{value:'cron',label:'Cron 定时'},{value:'interval',label:'间隔执行'}]}, {key:'checkinCron',label:'签到 Cron',hint:'每日 08:00 = 0 8 * * *。高级表达式按服务器时区执行。'}, {key:'checkinIntervalHours',label:'签到间隔（小时）',kind:'number',min:1,max:24},{key:'balanceRefreshCron',label:'余额刷新 Cron'},{key:'modelAvailabilityProbeEnabled',label:'批量模型测活',kind:'boolean',hint:'启用后会调用上游接口，可能产生费用。'}];
export const advancedFields: SettingsField[] = [
  {key:'proxyToken',label:'下游访问令牌',kind:'secret'}, {key:'adminIpAllowlist',label:'管理端 IP 白名单',kind:'list',hint:'每行一个 IP 或 IPv4 CIDR；保存时必须保留当前请求 IP。'},
  {key:'globalBlockedBrands',label:'屏蔽品牌',kind:'list'}, {key:'globalAllowedModels',label:'全局模型白名单',kind:'list',hint:'空列表不限；修改后刷新模型并重建路由。'},
  {key:'payloadRules',label:'Payload 规则（JSON）',kind:'json'}, {key:'proxyErrorKeywords',label:'上游错误关键词',kind:'list'},{key:'proxyEmptyContentFailEnabled',label:'空内容判定失败',kind:'boolean'},
  {key:'proxyDebugTraceEnabled',label:'代理调试记录',kind:'boolean'},{key:'proxyDebugCaptureHeaders',label:'调试采集请求头',kind:'boolean'},{key:'proxyDebugCaptureBodies',label:'调试采集请求体',kind:'boolean'},{key:'proxyDebugCaptureStreamChunks',label:'调试采集流分片',kind:'boolean'},
  {key:'proxyDebugTargetSessionId',label:'调试目标 Session ID'},{key:'proxyDebugTargetClientKind',label:'调试目标客户端'},{key:'proxyDebugTargetModel',label:'调试目标模型'},{key:'proxyDebugRetentionHours',label:'调试保留小时',kind:'number',min:1},{key:'proxyDebugMaxBodyBytes',label:'调试正文上限（字节）',kind:'number',min:1024},
];
