import { useState } from 'react';
import { Section, Field } from '@/components/shared/ManagementUi';
import { Input } from '@/components/ui/controls';
import { Button } from '@/components/ui/button';
import { clearAppInstallationState } from '../../../../appLocalState';
import { ResourceFeedback } from '../management/ResourceFeedback';
import { api, operationsDomains, useOperationsAction } from './useOperations';
import { ConfirmAction } from './OperationsUi';

export function AdminMaintenancePanel() {
  const action = useOperationsAction(); const [oldToken,setOldToken] = useState(''); const [newToken,setNewToken] = useState('');
  return <div className="space-y-5"><Section title="管理员凭据" description="验证当前 Token 后更新管理员凭据，并更新当前浏览器会话。其他客户端需要重新登录。"><form className="space-y-4" onSubmit={(event) => {event.preventDefault();void action.run((options) => api.changeAuthToken(oldToken,newToken,options),[],'管理员凭据已更新');}}><Field label="当前管理员 Token"><Input type="password" autoComplete="current-password" required value={oldToken} onChange={(event) => setOldToken(event.target.value)} /></Field><Field label="新管理员 Token"><Input type="password" autoComplete="new-password" required value={newToken} onChange={(event) => setNewToken(event.target.value)} /></Field><Button disabled={action.busy} type="submit">更新管理员 Token</Button></form></Section>
    <Section title="维护" description="各操作的影响范围独立，确认后才执行。清空操作无法在页面撤销。"><div className="flex flex-wrap gap-3"><ConfirmAction title="清缓存并重建路由" description="清理模型与路由缓存并启动后台模型刷新和路由重建，任务终态后更新页面。" busy={action.busy} onConfirm={async () => {await action.run(api.clearRuntimeCache,operationsDomains,'缓存清理与路由重建完成');}} /><ConfirmAction title="清空使用数据" description="删除真实代理用量与统计数据并重置相关计数，不删除资源配置。" busy={action.busy} onConfirm={async () => {await action.run(api.clearUsageData,operationsDomains,'使用数据已清理');}} /><ConfirmAction title="恢复出厂设置" description="永久删除当前实例业务配置、账号、令牌、路由、日志和设置。执行后退出登录并清理安装级浏览器状态。请先导出备份。" busy={action.busy} onConfirm={async () => {const result = await action.run(api.factoryReset,operationsDomains);if(result && typeof result==='object' && 'success' in result && result.success===true){clearAppInstallationState();window.location.reload();}}} /></div></Section><ResourceFeedback error={action.error} notice={action.notice} />
  </div>;
}
