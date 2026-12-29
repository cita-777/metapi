import { BalanceConversionNote } from '../../../../components/BalanceConversionNote';
import { useI18n } from '@/i18n';
import { useState, type ReactNode } from 'react';
import { ChevronDown, Plus } from 'lucide-react';
import { cn } from '@/lib/utils';
import { stripTrailingSlashes } from '../../../../../shared/urlNormalization.js';
import { formatDateTimeMinuteLocal } from '../../../../domain/displayFormat';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { useErrorText } from '@/components/shared/ErrorText';
import { LampRow } from '@/components/shared/Lamps';
import { PickSlot, type TileSlot } from '@/components/shared/Ledger';
import { Money } from '@/components/shared/Money';
import { OpenMark } from '@/components/shared/OpenMark';
import { RowFailure, type Failure } from '@/components/shared/RowFailure';
import { RowMenu, type RowAction } from '@/components/shared/RowMenu';
import { connectionLabel, connectionLamp, connectionProblem, connectionStatus, shortReason } from './connectionState';
import type { ManagementAccount, ManagementSite } from './resourceQueries';
import { officialBrand, platformLabel } from './siteSetup';

/** 连接更多时先收起一部分，同一排的卡片不会被撑得太高。 */
const MAX_CONNECTIONS = 4;

/** 搜索框能搜到的连接信息。 */
export const connectionText = (account: ManagementAccount) =>
  `${account.displayName} ${account.username ?? ''} ${account.oauthProvider ?? ''} ${account.note}`;

/** 选择框用的连接 ID，和站点 ID 分开。 */
export const connectionKey = (id: number) => `connection:${id}`;

/** 地址去掉协议和末尾斜杠，窄卡片里能多显示几个字。 */
const shortUrl = (url: string) => stripTrailingSlashes(url.replace(/^https?:\/\//, ''));

/** 一个连接的模型数量、修复按钮、菜单和刚才没做成的事。 */
interface ConnectionSlots {
  models: ReactNode;
  repair: ReactNode;
  menu: RowAction[];
  failure?: Failure;
}

function ConnectionLine({
  account,
  siteName,
  slot,
  models,
  repair,
  menu,
  failure,
  open,
  onOpen,
}: ConnectionSlots & {
  account: ManagementAccount;
  siteName: string;
  slot: TileSlot;
  open: boolean;
  onOpen: () => void;
}) {
  const { t } = useI18n();
  const errorText = useErrorText();
  const key = connectionKey(account.id);
  const hasBalanceDetails = account.balanceUsed != null || !!account.balanceConversion;
  const label = connectionLabel(account, siteName);
  // 平时不写在卡片上的信息，指到名称时能看到。
  const details = [
    account.displayName,
    account.username !== account.displayName && account.username,
    account.note,
    account.hasProxy && t('使用单独的代理'),
    account.balance !== null &&
      account.lastBalanceRefresh &&
      t(`余额更新于 ${formatDateTimeMinuteLocal(account.lastBalanceRefresh)}`),
  ]
    .filter(Boolean)
    .join('\n');
  const lamp = connectionLamp(account);
  const rawProblem = connectionProblem(account);
  const problem = rawProblem ? errorText(rawProblem) : '';
  const statusText = problem || t(connectionStatus(account));
  // 站点停用时整张卡片已经变淡，这里只管单独停用的连接。
  const dim = account.status === 'disabled' && account.site.status === 'active';
  return (
    <li
      data-selected={slot.isItemPicked(key) || undefined}
      className="cb-line flex min-h-12 items-center gap-3 px-3 py-1 text-control"
    >
      {open && <OpenMark />}
      {slot.picking && !slot.picked && <PickSlot picking picker={slot.itemPicker(key, account.displayName)} />}
      <span
        aria-hidden="true"
        title={statusText}
        data-state={lamp}
        className="cb-lamp h-4 w-1.5 shrink-0 rounded-full"
      />
      {/* 只让中间的内容换行，选择框、状态灯和菜单始终留在两侧。 */}
      <div className="flex min-w-0 flex-1 flex-wrap items-center justify-end gap-x-3 gap-y-1">
        <div className={cn('min-w-0 grow', hasBalanceDetails ? 'basis-36' : 'basis-14')}>
          <button
            type="button"
            data-line-main
            data-record="connection"
            aria-current={open || undefined}
            data-dim={dim}
            aria-label={`${account.displayName}，${statusText}`}
            onClick={onOpen}
            className="block w-full"
          >
            <span
              translate={label === account.displayName ? 'no' : undefined}
              title={details}
              className="block truncate font-medium"
            >
              {label}
            </span>
            {problem && !failure && account.site.status === 'active' && (
              <span
                translate="no"
                title={problem}
                className={cn(
                  'block text-xs',
                  account.hasModelKey === false ? 'whitespace-normal wrap-anywhere' : 'truncate',
                  lamp === 'error' ? 'text-[var(--cb-down)]' : 'text-[var(--cb-warn)]',
                )}
              >
                {shortReason(problem)}
              </span>
            )}
            {hasBalanceDetails && (
              <span className="cb-faint flex flex-wrap gap-x-3 text-xs wrap-anywhere">
                {account.balanceConversion && <BalanceConversionNote conversion={account.balanceConversion} />}
                {account.balanceUsed != null && (
                  <span>
                    累计消费 <Money value={account.balanceUsed} className="inline-block max-w-full whitespace-normal" />
                  </span>
                )}
              </span>
            )}
          </button>
          {failure && <RowFailure failure={failure} />}
        </div>
        {repair || <span data-dim={dim} className="max-w-full wrap-anywhere">{models}</span>}
        {account.balance !== null && (
          <span data-dim={dim} className="max-w-full text-sm font-semibold">
            <Money value={account.balance} className="whitespace-normal wrap-anywhere" />
          </span>
        )}
      </div>
      <span data-quiet className="cb-reveal -mr-1 -ml-1.5 inline-flex">
        <RowMenu name={account.displayName} items={menu} />
      </span>
    </li>
  );
}

/** 一个站点和它的连接：上面是站点，点开改站点；下面一行一个连接，点开改凭据。 */
export function SiteCard({
  site,
  accounts,
  placed,
  slot,
  control,
  menu,
  failure,
  connection,
  onOpen,
  onOpenConnection,
  openConnection,
  onConnect,
}: {
  site: ManagementSite;
  accounts: readonly ManagementAccount[];
  /** 排序用的样子：刚停用的连接还留在原处。 */
  placed: (account: ManagementAccount) => ManagementAccount;
  slot: TileSlot;
  control: ReactNode;
  menu: RowAction[];
  /** 站点上刚才没做成的事，写在地址的位置。 */
  failure?: Failure;
  connection: (account: ManagementAccount) => ConnectionSlots;
  onOpen?: () => void;
  onOpenConnection: (account: ManagementAccount) => void;
  /** 正在改哪个连接。 */
  openConnection?: number;
  /** 给还没有连接的站点添加第一个。 */
  onConnect: () => void;
}) {
  const { t } = useI18n();
  const errorText = useErrorText();
  const [expanded, setExpanded] = useState(false);
  const dim = site.status !== 'active';
  const brand = officialBrand(site.url);
  const balances = accounts.filter((account) => account.balance !== null);
  const proxied = site.hasProxy || site.useSystemProxy;
  const limits = [
    site.globalWeight !== 1 && `权重 ${site.globalWeight}`,
    site.maxConcurrency > 0 && `并发 ${site.maxConcurrency}`,
    proxied && '代理',
  ].filter(Boolean);

  // 收起时先留下搜到的和出问题的连接。
  const collapsible = accounts.length > MAX_CONNECTIONS;
  const isMatch = (account: ManagementAccount) =>
    slot.query !== '' && connectionText(account).toLowerCase().includes(slot.query);
  const rank = (account: ManagementAccount) => (isMatch(account) ? 0 : connectionProblem(placed(account)) ? 1 : 2);
  const kept = Math.max(MAX_CONNECTIONS - 1, accounts.filter(isMatch).length);
  const ordered = collapsible && !expanded ? [...accounts].sort((left, right) => rank(left) - rank(right)) : accounts;
  const hidden = collapsible && !expanded ? ordered.slice(kept) : [];

  return (
    <article
      data-selected={slot.picked || undefined}
      data-expanded={expanded || undefined}
      className="cb-pane flex h-full flex-col p-2"
    >
      {slot.open && <OpenMark shape="tile" />}
      <div className="cb-line flex items-center gap-3 px-3 pt-2.5 pb-3">
        {/* 名称就是站点的标志，批量选择时前面才出现选择框。 */}
        {slot.picking && slot.picker && <PickSlot picking picker={slot.picker} />}
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <button
              type="button"
              data-line-main
              data-record="site"
              aria-current={slot.open || undefined}
              data-dim={dim}
              disabled={!onOpen}
              onClick={onOpen}
              className="flex min-w-0 flex-1 items-center gap-2 text-base leading-snug font-semibold tracking-[-0.01em]"
            >
              {brand && <BrandAvatar model={brand} size={18} />}
              <span translate="no" title={site.name} className="truncate">
                {site.name}
              </span>
            </button>
            <div className="-mr-1 flex items-center gap-1.5">
              {control}
              <span className="cb-reveal inline-flex">
                <RowMenu name={site.name} items={menu} />
              </span>
            </div>
          </div>
          {!onOpen && <p className="cb-muted text-xs">共享站点，仅可单独管理连接</p>}
          {failure ? (
            <RowFailure failure={failure} />
          ) : (
            <p data-dim={dim} className="cb-faint flex flex-wrap items-baseline justify-between gap-x-3 text-xs">
              <span translate="no" title={`${t(platformLabel(site.platform))} ${site.url}`} className="truncate">
                {shortUrl(site.url)}
              </span>
              <span className="flex min-w-0 flex-wrap items-baseline gap-x-3 wrap-anywhere">
                {limits.length > 0 && (
                  <span title={proxied ? (site.hasProxy ? '使用单独的代理' : '使用系统代理') : undefined}>
                    {limits.join('  ')}
                  </span>
                )}
                {/* 只有一个余额时，下面那一行已经写了。 */}
                {balances.length > 1 && (
                  <span className="font-semibold">
                    <span className="sr-only">余额合计 </span>
                    <Money
                      value={balances.reduce((sum, account) => sum + (account.balance ?? 0), 0)}
                      className="whitespace-normal"
                    />
                  </span>
                )}
              </span>
            </p>
          )}
        </div>
      </div>
      <div data-dim={dim}>
        {accounts.length > 0 && (
          <ul aria-label={`${site.name} 的连接`}>
            {ordered.slice(0, ordered.length - hidden.length).map((account) => (
              <ConnectionLine
                key={account.id}
                account={account}
                siteName={site.name}
                slot={slot}
                open={account.id === openConnection}
                onOpen={() => onOpenConnection(account)}
                {...connection(account)}
              />
            ))}
          </ul>
        )}
        {collapsible && (
          <button
            type="button"
            aria-expanded={expanded}
            onClick={() => setExpanded(!expanded)}
            className="cb-line cb-muted flex min-h-10 w-full cursor-pointer items-center gap-3 px-3 text-xs outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {hidden.length > 0 ? (
              <>
                <LampRow
                  max={12}
                  items={hidden.map((account) => {
                    const problem = connectionProblem(account);
                    return {
                      id: String(account.id),
                      name: account.displayName,
                      state: connectionLamp(account),
                      status: problem ? errorText(problem) : t(connectionStatus(account)),
                    };
                  })}
                />
                {`还有 ${hidden.length} 个`}
              </>
            ) : (
              '收起'
            )}
            <ChevronDown aria-hidden="true" className={cn('ml-auto size-3.5', expanded && 'rotate-180')} />
          </button>
        )}
        {accounts.length === 0 && (
          <button
            type="button"
            onClick={onConnect}
            className="cb-socket cb-muted flex min-h-12 w-full cursor-pointer items-center justify-center gap-1.5 text-control font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <Plus className="size-3.5" aria-hidden="true" />
            添加连接
          </button>
        )}
      </div>
    </article>
  );
}
