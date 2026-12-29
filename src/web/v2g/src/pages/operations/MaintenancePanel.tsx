import { clearAppInstallationState } from '../../../../appLocalState';
import { isRecord } from '../../../../valueHelpers';
import { ResourceFeedback } from '../management/ResourceFeedback';
import { ConfirmAction } from './OperationsUi';
import { SettingRow, SettingsGroup } from './SettingsRows';
import { api, operationsDomains, useOperationsAction } from './useOperations';

const RESETS = [
  {
    title: '重置全部路由',
    button: '重置',
    hint: '删除现有路由，再按当前模型重新生成',
    confirm:
      '现有的全部路由都会删除，包括你新建或调整过的，无法恢复。重新生成期间调用可能失败。限定了路由的下游密钥要重新选择路由。',
    confirmLabel: '删除并重新生成',
    action: 'clear-cache',
    done: '路由已重新生成',
  },
  {
    title: '清空使用数据',
    button: '清空',
    hint: '删除使用日志和用量统计',
    confirm: '全部使用日志和用量统计都会删除，通道的成功率和冷却也会重置，无法恢复。',
    confirmLabel: '清空使用数据',
    action: 'clear-usage',
    done: '使用数据已清空',
  },
] as const;

export function MaintenancePanel() {
  const action = useOperationsAction();
  return (
    <>
      <ResourceFeedback error={action.error} notice={action.notice} />
      <SettingsGroup>
        {RESETS.map((item) => (
          <SettingRow key={item.title} label={item.title} hint={item.hint}>
            <ConfirmAction
              title={item.title}
              description={item.confirm}
              confirmLabel={item.confirmLabel}
              destructive
              busy={action.busy}
              onConfirm={async () => {
                await action.run(async (options) => {
                  const result = await api.settings.maintain(item.action, options);
                  if (result.action !== 'clear-cache') return result;
                  return result.rebuild ?? {
                    success: false,
                    message: '路由已删除，重建未启动，请到路由页重新生成',
                  };
                }, operationsDomains, item.done);
              }}
            >
              {item.button}
            </ConfirmAction>
          </SettingRow>
        ))}
      </SettingsGroup>
      <SettingsGroup>
        <SettingRow label="恢复出厂设置" hint="清除业务数据，保留管理员令牌、全局访问令牌和系统代理">
          <ConfirmAction
            title="恢复出厂设置"
            description="站点、连接、令牌、下游密钥、路由、日志和其他设置都会永久删除，无法恢复，建议先导出备份。管理员令牌、全局访问令牌和系统代理会保留。完成后需要重新登录。"
            confirmLabel="全部删除"
            destructive
            busy={action.busy}
            onConfirm={async () => {
              const result = await action.run((options) => api.settings.maintain('factory-reset', options), operationsDomains);
              if (!isRecord(result) || result.action !== 'factory-reset') return;
              clearAppInstallationState();
              window.location.reload();
            }}
          >
            恢复
          </ConfirmAction>
        </SettingRow>
      </SettingsGroup>
    </>
  );
}
