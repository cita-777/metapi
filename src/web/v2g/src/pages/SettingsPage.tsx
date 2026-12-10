import { useState } from 'react';
import { PageHeading, Section, Field } from '@/components/shared/ManagementUi';
import { Tabs, TabsList, TabsTrigger, TabsContent, Input } from '@/components/ui/controls';
import { Button } from '@/components/ui/button';
import { ResourceFeedback } from './management/ResourceFeedback';
import { api, useRuntimeSettings, useOperationsAction } from './operations/useOperations';
import { SettingsFields, settingsFieldRevision, generalFields, requestFields, scheduleFields, advancedFields } from './operations/SettingsFields';
import { DatabasePanel } from './operations/DatabasePanel';
import { AdminMaintenancePanel } from './operations/AdminMaintenancePanel';
import { UpdateCenterPanel } from './operations/UpdateCenterPanel';

export default function SettingsPage() {
  const resource = useRuntimeSettings(); const action = useOperationsAction(); const [dailyTime,setDailyTime] = useState('08:00');
  const settings = resource.data;
  return <div className="space-y-5"><PageHeading title="系统设置" description="配置运行中的网关、计划任务、网络与维护。每组仅提交实际编辑字段。" /><ResourceFeedback loading={resource.loading} error={resource.error ?? action.error} notice={action.notice} retry={() => void resource.reload()} />
    {settings?.pendingFields.length ? <Section title="已保存的待生效设置" description={settings.pendingFields.join('、')}><Button disabled={action.busy} onClick={() => void action.run(api.applyRuntimeSettings)}>重试运行应用</Button></Section> : null}
    <Tabs defaultValue="general"><TabsList>{[['general','通用'],['request','路由与请求'],['schedule','计划任务'],['network','网络代理'],['advanced','高级配置'],['database','数据库'],['admin','管理员与维护'],['update','更新中心']].map(([value,label]) => <TabsTrigger key={value} value={value}>{label}</TabsTrigger>)}</TabsList>
      {settings && <><TabsContent value="general" className="mt-5"><SettingsFields key={`general:${settingsFieldRevision(settings,generalFields)}`} initial={settings} fields={generalFields} title="通用配置" description="工作区名称用于显示；日志按服务器调度清理。" /></TabsContent><TabsContent value="request" className="mt-5"><SettingsFields key={`request:${settingsFieldRevision(settings,requestFields)}`} initial={settings} fields={requestFields} title="请求与路由" /></TabsContent><TabsContent value="schedule" className="mt-5 space-y-5"><p className="cb-muted text-sm">服务器时区：{settings.serverTimeZone}</p><Section title="每日签到时间" description="应用此时间会切换为每日 Cron 调度。其他调度字段可在下方高级表单中保留和编辑。"><Field label="每天执行时间"><Input type="time" value={dailyTime} onChange={(event) => setDailyTime(event.target.value)} /></Field><Button size="sm" disabled={action.busy || !dailyTime} onClick={() => {const [hour,minute]=dailyTime.split(':');void action.run((options) => api.updateOperationsSettings({checkinScheduleMode:'cron',checkinCron:`${Number(minute)} ${Number(hour)} * * *`},options));}}>应用每日时间</Button></Section><SettingsFields key={`schedule:${settingsFieldRevision(settings,scheduleFields)}`} initial={settings} fields={scheduleFields} title="自动调度" /></TabsContent><TabsContent value="network" className="mt-5 space-y-5"><SettingsFields key={`network:${settings.systemProxyUrl}`} initial={settings} fields={[{key:'systemProxyUrl',label:'系统代理 URL',hint:'http(s)/socks URL；留空并保存可禁用系统代理。'}]} title="系统代理" /><Button variant="secondary" disabled={action.busy} onClick={() => void action.run((options) => api.testSystemProxy({proxyUrl:settings.systemProxyUrl},options),[],'系统代理测试完成')}>测试已保存的系统代理</Button></TabsContent><TabsContent value="advanced" className="mt-5"><p className="cb-muted mb-3 text-xs">当前管理请求 IP：{settings.currentAdminIp}</p><SettingsFields key={`advanced:${settingsFieldRevision(settings,advancedFields)}`} initial={settings} fields={advancedFields} title="高级网关配置" /></TabsContent></>}
      <TabsContent value="database" className="mt-5"><DatabasePanel /></TabsContent><TabsContent value="admin" className="mt-5"><AdminMaintenancePanel /></TabsContent><TabsContent value="update" className="mt-5"><UpdateCenterPanel /></TabsContent>
    </Tabs>
  </div>;
}
