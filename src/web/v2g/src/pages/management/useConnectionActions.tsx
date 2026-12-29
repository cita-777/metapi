import { runCheckin } from '../checkin/useCheckin';
import { createModelKeyPath } from './siteSetup';
import { Link } from 'react-router-dom';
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
import { inTurn } from '@/components/shared/inTurn';
import { Waiting } from '@/components/shared/Lamps';
import type { RowAction } from '@/components/shared/RowMenu';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/controls';
import {
  api,
  checkConnection,
  commandFailures,
  commandResult,
  hasSiteTokens,
  useResourceAction,
  type ManagementAccount,
  type Say,
} from './resourceQueries';
import { CONNECTION_DOMAINS, type ConnectionSwitches } from './useConnectionSwitches';

/** 连接能做的操作，站点页和 OAuth 页共用。OAuth 页查询额度，不检测状态。 */
export function useConnectionActions({
  power,
  quota = false,
  onEdit,
  onModels,
}: {
  power: ConnectionSwitches;
  quota?: boolean;
  onEdit: (account: ManagementAccount) => void;
  /** 看这个连接有哪些模型。 */
  onModels: (account: ManagementAccount) => void;
}) {
  const action = useResourceAction({ floating: true });
  // 检测和刷新要等很久，不挡住签到、置顶这些操作。
  const slow = useResourceAction({ floating: true });

  /** 逐个请求站点：连接多时不会超时，能看到进行到第几个，也能随时停下。 */
  const eachOf = async (
    accounts: readonly ManagementAccount[],
    { label, finish }: { label: (step?: string) => string; finish: (done: number, stopped: boolean) => string },
    request: (account: ManagementAccount, options: ApiRequestOptions) => Promise<unknown>,
    { signal }: ApiRequestOptions,
    say: Say,
  ) => {
    const stopping = new AbortController();
    const options = { signal: signal ? AbortSignal.any([signal, stopping.signal]) : stopping.signal };
    const failedItems: { name: string; message: string }[] = [];
    let done = 0;
    const [only] = accounts.length === 1 ? accounts : [];
    if (only) say(label());
    for (const [index, account] of accounts.entries()) {
      if (!only) say(label(`${index + 1}/${accounts.length}`), () => stopping.abort());
      try {
        // 检测失败也会更新连接状态。把回执交给 useResourceAction 刷新数据后再提示。
        const failures = commandFailures(commandResult(await request(account, options)));
        for (const { error } of failures) failedItems.push({ name: account.displayName, message: error });
      } catch (error) {
        if (stopping.signal.aborted) break;
        if (only || signal?.aborted) throw error;
        failedItems.push({ name: account.displayName, message: error instanceof Error ? error.message : '操作失败' });
      }
      done += 1;
    }
    return { success: true, failedItems, message: finish(done, stopping.signal.aborted) };
  };

  const refreshQuotas = async (accounts: readonly ManagementAccount[], options: ApiRequestOptions, say: Say) => {
    say('正在刷新额度…');
    // 服务器一次最多刷新这么多个。
    const result = await api.refreshOAuthConnectionQuotaBatch(accounts.slice(0, 100).map(({ id }) => id), options);
    const failedItems = result.items
      .filter((item) => !item.success)
      .map((item) => ({
        name: accounts.find(({ id }) => id === item.accountId)?.displayName ?? `#${item.accountId}`,
        message: item.error ?? '额度查询失败',
      }));
    // 单个账号查询失败也可能更新额度状态。让共享操作先重读数据，再由提示逐条翻译原因。
    return { success: true, failedItems };
  };

  /** 站点页检测状态，OAuth 页刷新额度。 */
  const check = (accounts: readonly ManagementAccount[]) =>
    slow.run(
      (options, say) =>
        quota
          ? refreshQuotas(accounts, options, say)
          : eachOf(
              accounts,
              {
                label: (step) => (step ? `正在检测 ${step}` : '正在检测状态…'),
                finish: (done, stopped) => (stopped ? `已停止，检测了 ${done} 个` : '状态检测已完成'),
              },
              checkConnection,
              options,
              say,
            ),
      ['accounts', 'oauth', 'models', 'routes'],
      '额度已刷新',
      { single: accounts.length === 1 },
    );

  const refreshBalances = (accounts: readonly ManagementAccount[]) =>
    slow.run(
      (options, say) =>
        eachOf(
          accounts,
          {
            label: (step) => (step ? `正在刷新余额 ${step}` : '正在刷新余额…'),
            finish: (done, stopped) => (stopped ? `已停止，刷新了 ${done} 个` : '余额已刷新'),
          },
          ({ id }, options) => api.refreshBalance(id, options),
          options,
          say,
        ),
      ['accounts', 'sites'],
      undefined,
      { single: accounts.length === 1 },
    );

  /** withPower 为 true 时菜单里带启用和停用，用在没有开关的地方。 */
  const menuOf = (account: ManagementAccount, withPower: boolean): RowAction[] => [
    { label: '查看模型', icon: <Layers />, onSelect: () => onModels(account) },
    ...(hasSiteTokens(account)
      ? [{ label: '管理令牌', icon: <KeyRound />, to: `/tokens?accountId=${account.id}` }]
      : []),
    ...(account.capabilities.canRefreshBalance
      ? [
          {
            label: '刷新余额',
            icon: <RefreshCw />,
            disabled: slow.busy,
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
                (options, say, wait) => runCheckin([account.id], options, say, wait, () => account.displayName),
                ['checkin', 'accounts', 'sites'],
                '签到已完成',
                { single: true },
              );
            },
          },
        ]
      : []),
    {
      label: quota ? '刷新额度' : '检测状态',
      icon: quota ? <Gauge /> : <Activity />,
      disabled: slow.busy,
      onSelect: () => {
        void check([account]);
      },
    },
    ...(withPower && account.status !== 'expired'
      ? [
          {
            label: account.status === 'active' ? '停用' : '启用',
            icon: <Power />,
            onSelect: () => {
              void power.set(account, account.status !== 'active');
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
          (options) => api.updateManagementAccount(account.id, { expectedIdentityRevision: account.identityRevision, isPinned: !account.isPinned }, options),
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
            inTurn(async () =>
              account.oauthProvider
                ? api.deleteOAuthConnection(account.id, account.identityRevision, options)
                : api.batchUpdateAccounts({ ids: [account.id], action: 'delete' }, options),
            ),
          CONNECTION_DOMAINS,
          '连接已删除',
        );
      },
    },
  ];

  /** 模型数量，点开看列表；还没有读到模型时直接给出读取按钮。 */
  const modelsOf = (account: ManagementAccount) => {
    if (account.hasModelKey === false) {
      return <Link className="text-xs underline" to={createModelKeyPath(account.id)}>新建或粘贴</Link>;
    }
    if (power.models.isReading(account)) return <Waiting label="正在读取模型" />;
    if (account.status === 'active' && account.modelCount === 0) {
      // 没读到的原因那一行已经有“重试”。
      return power.models.failure(account) ? null : (
        <Button size="xs" variant="secondary" onClick={() => power.models.read(account)}>
          读取模型
        </Button>
      );
    }
    return (
      <button
        type="button"
        title={`${formatInteger(account.modelCount)} 个模型`}
        className="cb-faint relative inline-flex cursor-pointer items-center gap-1.5 rounded-full tabular-nums after:absolute after:-inset-2.5 after:content-[''] outline-none hover:text-[var(--cb-text)] focus-visible:ring-2 focus-visible:ring-ring"
        onClick={() => onModels(account)}
      >
        <Layers className="size-3.5" aria-hidden="true" />
        {formatInteger(account.modelCount)}
        <span className="sr-only"> 个模型</span>
      </button>
    );
  };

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
        {...power.propsOf(account)}
      />
    );

  return {
    action,
    /** 正在检测或刷新。 */
    checking: slow.busy,
    check,
    refreshBalances,
    menuOf,
    modelsOf,
    repairOf,
    switchOf,
  };
}
