import { useState } from 'react';
import {
  Activity,
  CalendarCheck,
  Gauge,
  KeyRound,
  Layers,
  Pencil,
  Pin,
  PinOff,
  Power,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import type { ApiRequestOptions } from '../../../../api';
import { formatInteger } from '../../../../domain/displayFormat';
import { invalidateDomains, type DomainId } from '@/app/domainResources';
import { useErrorText } from '@/components/shared/ErrorText';
import type { RowAction } from '@/components/shared/RowMenu';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/controls';
import { AccountModels, modelsReadMessage } from './AccountModels';
import {
  api,
  commandResult,
  commandWarnings,
  discoverMissingModels,
  discoverModels,
  discoveredModelCount,
  hasSiteTokens,
  useResourceAction,
  type ManagementAccount,
} from './resourceQueries';

export const CONNECTION_DOMAINS: DomainId[] = ['accounts', 'oauth', 'sites', 'tokens', 'models', 'routes'];

export interface FailedItem {
  id: number;
  message: string;
}

export function failedItemsOf(result: Record<string, unknown>): FailedItem[] {
  return Array.isArray(result.failedItems) ? result.failedItems : [];
}

/** 启用或停用连接。启用后补读还没有读过的模型，凭据失效的跳过并说明原因。 */
export async function setConnectionsEnabled(
  accounts: readonly ManagementAccount[],
  enabled: boolean,
  options: ApiRequestOptions,
) {
  const usable = enabled ? accounts.filter((account) => account.status !== 'expired') : accounts;
  const [only] = usable;
  const status = enabled ? 'active' : 'disabled';
  const result = !only
    ? { success: true }
    : commandResult(
        usable.length === 1
          ? await api.updateManagementAccount(only.id, { status }, options)
          : await api.batchUpdateAccounts(
              { ids: usable.map(({ id }) => id), action: enabled ? 'enable' : 'disable' },
              options,
            ),
      );
  const failedItems = [
    ...failedItemsOf(result),
    ...accounts
      .filter((account) => !usable.includes(account))
      .map(({ id }) => ({ id, message: '凭据已失效，请先更新凭据' })),
  ];
  const missing = enabled
    ? await discoverMissingModels(
        usable.filter(({ id }) => !failedItems.some((item) => item.id === id)),
        options,
      )
    : {};
  return { ...result, ...missing, failedItems };
}

/** 连接能做的操作，站点页和 OAuth 页共用。OAuth 页查询额度，不检测状态。 */
export function useConnectionActions({
  quota = false,
  sharedSiteIds,
  onEdit,
}: {
  quota?: boolean;
  sharedSiteIds?: ReadonlySet<number>;
  onEdit: (account: ManagementAccount) => void;
}) {
  const action = useResourceAction();
  const errorText = useErrorText();
  const [progress, setProgress] = useState('');
  const [models, setModels] = useState<ManagementAccount | null>(null);

  /** 逐个请求站点：连接多时不会超时，也能显示进行到第几个。失败的写明是哪个连接。 */
  const eachOf = async (
    accounts: readonly ManagementAccount[],
    label: string,
    request: (id: number) => Promise<unknown>,
    options: ApiRequestOptions,
  ) => {
    const failedItems: { name: string; message: string }[] = [];
    for (const [index, { id, displayName: name }] of accounts.entries()) {
      if (accounts.length > 1) setProgress(`${label} ${index + 1}/${accounts.length}`);
      try {
        const result = commandResult(await request(id));
        failedItems.push(...commandWarnings(result).map((message) => ({ name, message })));
      } catch (error) {
        if (accounts.length === 1 || options.signal?.aborted) throw error;
        failedItems.push({ name, message: error instanceof Error ? error.message : '操作失败' });
      }
    }
    return { success: true, failedItems };
  };

  const refreshQuotas = async (accounts: readonly ManagementAccount[], options: ApiRequestOptions) => {
    // 服务器一次最多刷新这么多个。
    const result = await api.refreshOAuthConnectionQuotaBatch(accounts.slice(0, 100).map(({ id }) => id), options);
    const failedItems = result.items
      .filter((item) => !item.success)
      .map((item) => ({
        name: accounts.find(({ id }) => id === item.accountId)?.displayName ?? `#${item.accountId}`,
        message: errorText(item.error ?? '额度查询失败'),
      }));
    const [failure] = failedItems;
    if (failure && accounts.length === 1) {
      if (result.items[0]?.quota && !options.signal?.aborted) invalidateDomains(['oauth']);
      throw new Error(failure.message);
    }
    return { success: true, failedItems };
  };

  /** 站点页检测状态，OAuth 页刷新额度。 */
  const check = async (accounts: readonly ManagementAccount[]) => {
    await action.run(
      (options) =>
        quota
          ? refreshQuotas(accounts, options)
          : eachOf(
              accounts,
              '正在检测',
              (id) => api.refreshAccountHealth({ accountId: id, wait: true }, options),
              options,
            ),
      ['accounts', 'oauth', 'models', 'routes'],
      quota ? '额度已刷新' : '状态检测已完成',
    );
    setProgress('');
  };

  const refreshBalances = async (accounts: readonly ManagementAccount[]) => {
    await action.run(
      (options) => eachOf(accounts, '正在刷新余额', (id) => api.refreshBalance(id, options), options),
      ['accounts', 'sites'],
      '余额已刷新',
    );
    setProgress('');
  };

  const setEnabled = (accounts: readonly ManagementAccount[], enabled: boolean) =>
    action.run(
      async (options) => {
        const result = await setConnectionsEnabled(accounts, enabled, options);
        return {
          ...result,
          failedItems: result.failedItems.map((item) => ({ ...item, message: errorText(item.message) })),
        };
      },
      CONNECTION_DOMAINS,
      (completed) => {
        if (!enabled) return '连接已停用';
        const count = discoveredModelCount(completed);
        return count === undefined ? '连接已启用' : `连接已启用，发现 ${count} 个模型`;
      },
    );

  /** power 为 true 时菜单里带启用和停用，用在没有开关的地方。 */
  const menuOf = (account: ManagementAccount, power: boolean): RowAction[] => [
    { label: '查看模型', icon: <Layers />, onSelect: () => setModels(account) },
    ...(hasSiteTokens(account)
      ? [{ label: '管理令牌', icon: <KeyRound />, to: `/tokens?accountId=${account.id}` }]
      : []),
    ...(account.capabilities.canRefreshBalance
      ? [
          {
            label: '刷新余额',
            icon: <RefreshCw />,
            disabled: action.busy,
            onSelect: () => {
              void refreshBalances([account]);
            },
          },
        ]
      : []),
    ...(account.capabilities.canCheckin
      ? [
          {
            label: '签到',
            icon: <CalendarCheck />,
            disabled: action.busy,
            onSelect: () => {
              void action.run(
                (options) => api.triggerCheckin(account.id, options),
                ['checkin', 'accounts', 'sites'],
                '签到已完成',
              );
            },
          },
        ]
      : []),
    {
      label: quota ? '刷新额度' : '检测状态',
      icon: quota ? <Gauge /> : <Activity />,
      disabled: action.busy,
      onSelect: () => {
        void check([account]);
      },
    },
    ...(power && account.status !== 'expired'
      ? [
          {
            label: account.status === 'active' ? '停用' : '启用',
            icon: <Power />,
            disabled: action.busy,
            onSelect: () => {
              void setEnabled([account], account.status !== 'active');
            },
          },
        ]
      : []),
    {
      label: account.isPinned ? '取消置顶' : '置顶',
      icon: account.isPinned ? <PinOff /> : <Pin />,
      disabled: action.busy,
      onSelect: () => {
        void action.run(
          (options) => api.updateManagementAccount(account.id, { isPinned: !account.isPinned }, options),
          ['accounts'],
          account.isPinned ? '已取消置顶' : '已置顶',
        );
      },
    },
    { label: '编辑', icon: <Pencil />, onSelect: () => onEdit(account) },
    {
      label: '删除',
      icon: <Trash2 />,
      disabled: action.busy,
      confirm: {
        title: (
          <>
            删除 <span translate="no">{account.displayName}</span>？
          </>
        ),
        description: '它的令牌和路由通道会一起移除，历史日志保留。',
        confirmLabel: '删除连接',
      },
      onSelect: () => {
        void action.run(
          (options) =>
            account.oauthProvider
              ? api.deleteOAuthConnection(account.id, options)
              : api.deleteAccount(account.id, options),
          CONNECTION_DOMAINS,
          '连接已删除',
        );
      },
    },
  ];

  /** 模型数量，点开看列表；还没有读到模型时直接给出读取按钮。 */
  const modelsOf = (account: ManagementAccount) =>
    account.status === 'active' && account.modelCount === 0 ? (
      <Button
        size="xs"
        variant="secondary"
        disabled={action.busy}
        onClick={() => {
          void action.run(
            (options) => discoverModels(account.id, account.identityRevision, options),
            ['accounts', 'tokens', 'models', 'routes'],
            modelsReadMessage,
          );
        }}
      >
        读取模型
      </Button>
    ) : (
      <button
        type="button"
        title={`${formatInteger(account.modelCount)} 个模型`}
        className="cb-faint relative inline-flex cursor-pointer items-center gap-1.5 rounded-full tabular-nums after:absolute after:-inset-2.5 after:content-[''] outline-none hover:text-[var(--cb-text)] focus-visible:ring-2 focus-visible:ring-ring"
        onClick={() => setModels(account)}
      >
        <Layers className="size-3.5" aria-hidden="true" />
        {formatInteger(account.modelCount)}
        <span className="sr-only"> 个模型</span>
      </button>
    );

  /** 凭据失效时打开开关不会恢复连接，直接给出更新凭据的入口。 */
  const repairOf = (account: ManagementAccount) =>
    account.status === 'expired' && (
      <Button size="xs" onClick={() => onEdit(account)}>
        {account.oauthProvider ? '重新授权' : '更新凭据'}
      </Button>
    );

  const switchOf = (account: ManagementAccount) =>
    account.status !== 'expired' && (
      <Switch
        size="sm"
        className="max-md:hidden"
        aria-label={`启用连接 ${account.displayName}`}
        checked={account.status === 'active'}
        disabled={action.busy}
        onCheckedChange={(enabled) => {
          void setEnabled([account], enabled);
        }}
      />
    );

  return {
    action,
    /** 正在处理第几个，例如“正在检测 12/45”。只处理一个时为空。 */
    progress,
    check,
    refreshBalances,
    setEnabled,
    menuOf,
    modelsOf,
    repairOf,
    switchOf,
    drawer: models && <AccountModels account={models} sharedSite={sharedSiteIds?.has(models.siteId)} onClose={() => setModels(null)} />,
  };
}
