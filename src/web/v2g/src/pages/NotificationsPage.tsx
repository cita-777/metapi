import { useState } from 'react';
import { PageHeading, Section } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { notificationResultSchema } from '../../../domain/operationsContracts';
import { ResourceFeedback } from './management/ResourceFeedback';
import { SettingsFields, settingsFieldRevision, type SettingsField } from './operations/SettingsFields';
import { api, useOperationsAction, useRuntimeSettings } from './operations/useOperations';

const channels: Array<{title:string;fields:SettingsField[]}> = [
  {title:'Webhook',fields:[{key:'webhookEnabled',label:'启用 Webhook',kind:'boolean'},{key:'webhookUrl',label:'Webhook URL'}]},
  {title:'Bark',fields:[{key:'barkEnabled',label:'启用 Bark',kind:'boolean'},{key:'barkUrl',label:'Bark URL'}]},
  {title:'Server 酱',fields:[{key:'serverChanEnabled',label:'启用 Server 酱',kind:'boolean'},{key:'serverChanKey',label:'SendKey',kind:'secret'}]},
  {title:'Telegram',fields:[{key:'telegramEnabled',label:'启用 Telegram',kind:'boolean'},{key:'telegramApiBaseUrl',label:'Telegram API Base URL'},{key:'telegramBotToken',label:'Telegram Bot Token',kind:'secret'},{key:'telegramChatId',label:'Telegram Chat ID'},{key:'telegramMessageThreadId',label:'Telegram Topic ID'},{key:'telegramUseSystemProxy',label:'Telegram 使用系统代理',kind:'boolean'}]},
  {title:'SMTP',fields:[{key:'smtpEnabled',label:'启用 SMTP',kind:'boolean'},{key:'smtpHost',label:'SMTP 主机'},{key:'smtpPort',label:'SMTP 端口',kind:'number',min:1,max:65535},{key:'smtpSecure',label:'SMTP TLS 安全连接',kind:'boolean'},{key:'smtpUser',label:'SMTP 用户名'},{key:'smtpPass',label:'SMTP 密码',kind:'secret'},{key:'smtpFrom',label:'发件人地址'},{key:'smtpTo',label:'收件人地址'}]},
];
const conditions: SettingsField[] = [{key:'notifyEnabled',label:'自动通知总开关',kind:'boolean',hint:'控制自动通知与日报。关闭后仍记录系统事件。手工测试可独立发送。'},{key:'notifyErrors',label:'请求最终失败告警',kind:'boolean',hint:'内部回退最终成功时不发送失败通知。'},{key:'notifyBalance',label:'低余额告警',kind:'boolean',hint:'仅使用本次可靠 USD 余额；OAuth 非货币额度不触发。恢复后再次跌破可重新告警。'},{key:'notifyBalanceThresholdUsd',label:'余额阈值（USD）',kind:'number',min:0},{key:'notifyCooldownSec',label:'通知冷静期（秒）',kind:'number',min:0}];
export default function NotificationsPage() {
  const resource = useRuntimeSettings(); const action = useOperationsAction();
  const [result, setResult] = useState<ReturnType<typeof notificationResultSchema.parse> | null>(null);
  const test = async () => {
    const response = await action.run(api.testNotification, [], '通知测试完成');
    const parsed = notificationResultSchema.safeParse(response);
    if (parsed.success) setResult(parsed.data);
  };
  return <div className="space-y-5"><PageHeading title="通知设置" description="五个渠道可独立启用并同时投递。密码留空保留原值，清除必须显式勾选。" action={<Button size="sm" disabled={action.busy} onClick={() => void test()}>测试已保存的已启用渠道</Button>} />
    <ResourceFeedback loading={resource.loading} error={resource.error ?? action.error} notice={action.notice} retry={() => void resource.reload()} />
    <p className="cb-muted text-xs">测试使用服务器已保存的配置，忽略未保存草稿，并绕过总开关和冷静期；渠道自身的开关仍然生效。</p>
    {result && <Section title="逐渠道测试结果" description={`成功 ${result.succeeded} / 尝试 ${result.attempted}，失败 ${result.failed}`}><ul className="space-y-2 text-sm">{result.channels.map((channel) => <li key={channel.channel}>{channel.channel}：{channel.succeeded ? '投递成功' : channel.attempted ? '投递失败' : '未尝试'}{channel.error && ` · ${channel.error}`}</li>)}</ul></Section>}
    {resource.data && <><SettingsFields key={`conditions:${settingsFieldRevision(resource.data,conditions)}`} initial={resource.data} fields={conditions} title="触发条件" />{channels.map((channel) => <SettingsFields key={`${channel.title}:${settingsFieldRevision(resource.data as NonNullable<typeof resource.data>,channel.fields)}`} initial={resource.data as NonNullable<typeof resource.data>} fields={channel.fields} title={channel.title} afterSave={test} />)}</>}
  </div>;
}
