import { createModelKeyPath } from '../management/siteSetup';
import { createContext, useContext, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { AnimatePresence, motion, useIsPresent } from 'motion/react';
import { Cable, ChevronDown, KeyRound } from 'lucide-react';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { useErrorText } from '@/components/shared/ErrorText';
import { LampNote, LampRow, LineLamp } from '@/components/shared/Lamps';
import { OpenMark } from '@/components/shared/OpenMark';
import { RowFailure } from '@/components/shared/RowFailure';
import { RowMenu, type RowAction } from '@/components/shared/RowMenu';
import { TimeAgo } from '@/components/shared/TimeAgo';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/controls';
import { CORBEL_EXPO } from '@/components/ui/corbel-dashboard';
import { cn } from '@/lib/utils';
import { resolveConnectionLabel, siteBeside } from '../../../../domain/connectionLabel';
import {
  formatDayLabel,
  formatInteger,
  formatRelativeTime,
  formatUsd,
  parseServerUtcDateTime,
} from '../../../../domain/displayFormat';
import { useI18n } from '../../../../i18n';
import { connectionProblem, needsCredentialRepair, shortReason } from '../management/connectionState';
import { DAY, higherLimits, type Attention, type KeyLimit } from './attention';
import type { AttentionQueue } from './useAttention';

/** 先列这么多件，只多出一件时直接列出来。 */
const SHOWN = 4;
/** 修好以后灯先亮一会儿，再收起来。 */
const SOLVED_FOR = 0.9;

type ItemOf<Kind extends Attention['kind']> = Extract<Attention, { kind: Kind }>;

interface Desk {
  queue: AttentionQueue;
  openId: string | undefined;
  onOpen: (item: Attention) => void;
}

/** 正在收起的行拿不到新的属性，现在的情况要从这里读。 */
const DeskContext = createContext<Desk | null>(null);
const useDesk = () => useContext(DeskContext)!;

/** 一件要处理的事：是哪个东西、为什么、什么时候，后面是当场能点的办法和开关。 */
function Row({ item, icon, kind, name, to, reason, facts, time, action, control }: {
  item: Attention;
  icon: ReactNode;
  /** 是连接、密钥还是模型，图标看不见时念出来。 */
  kind: string;
  name: ReactNode;
  /** 点开去别的页面。不传时在旁边打开编辑面板。 */
  to?: string;
  reason: ReactNode;
  facts: readonly ReactNode[];
  time?: ReactNode;
  action: ReactNode;
  control?: ReactNode;
}) {
  const { queue, openId, onOpen } = useDesk();
  const { t } = useI18n();
  const present = useIsPresent();
  const open = present && openId === item.id;
  const solved = !present && queue.isSolved(item);
  const off = present && queue.isOff(item);
  const busy = present && queue.busy(item);
  const failure = present ? queue.failure(item) : undefined;
  /** 修好或停用以后，只说现在怎么样，原因和时间都不再提。 */
  const settled = solved ? '已恢复' : off && '已停用';
  const main = {
    'data-line-main': true,
    'data-dim': off,
    className: 'block max-w-full min-w-0 truncate text-left font-semibold outline-none',
    children: (
      <>
        <span className="sr-only">{`${t(kind)} `}</span>
        {name}
        {present && !off && <LampNote state={item.lamp} />}
      </>
    ),
  };
  return (
    <motion.li
      variants={{
        gone: (isSolved: (item: Attention) => boolean) => ({
          height: 0,
          opacity: 0,
          overflow: 'hidden',
          transition: { duration: 0.42, ease: CORBEL_EXPO, delay: isSolved(item) ? SOLVED_FOR : 0 },
        }),
      }}
      // 只在展开和收起时裁切，平时焦点框和滑动的底色都要能露出来。
      initial={{ height: 0, opacity: 0, overflow: 'hidden' }}
      animate={{ height: 'auto', opacity: 1, transition: { duration: 0.42, ease: CORBEL_EXPO }, transitionEnd: { overflow: 'visible' } }}
      exit="gone"
      className="-mx-3 @2xl/queue:col-span-full @2xl/queue:grid @2xl/queue:grid-cols-subgrid"
    >
      <div className="cb-line flex min-h-14 items-center gap-3 px-3 py-1.5 text-sm @2xl/queue:col-span-full @2xl/queue:grid @2xl/queue:min-h-12 @2xl/queue:grid-cols-subgrid">
        {open && <OpenMark />}
        <LineLamp state={solved ? 'on' : off ? 'off' : item.lamp} waiting={busy} />
        <span aria-hidden="true" className={cn('cb-muted shrink-0 [&_svg]:size-4', off && 'opacity-50')}>{icon}</span>
        <div className="min-w-0 flex-1 @2xl/queue:contents">
          {to ? (
            <Link to={to} {...main} />
          ) : (
            <button
              type="button"
              data-record="attention"
              aria-current={open || undefined}
              onClick={() => onOpen(item)}
              {...main}
              className={cn(main.className, 'cursor-pointer')}
            />
          )}
          {failure ? (
            <RowFailure failure={failure} className="@2xl/queue:pl-3 @2xl/queue:text-control" />
          ) : (
            <p className="flex min-w-0 items-baseline gap-4 text-xs @2xl/queue:pl-3 @2xl/queue:text-control">
              {settled ? <span className="cb-muted">{settled}</span> : (
                <span
                  className={cn(
                    'min-w-0 @max-2xl/queue:line-clamp-2 @2xl/queue:truncate',
                    item.lamp === 'error' ? 'text-[var(--cb-down)]' : 'text-[var(--cb-warn)]',
                  )}
                >
                  {reason}
                </span>
              )}
              {!settled && facts.map((fact, index) => fact && (
                <span key={index} className="cb-faint shrink-0 tabular-nums @max-2xl/queue:hidden">{fact}</span>
              ))}
            </p>
          )}
        </div>
        <span className="cb-faint text-right text-xs @max-2xl/queue:hidden">{!settled && time}</span>
        <div inert={!present || off} className={cn('flex shrink-0 justify-end transition-opacity duration-300 @2xl/queue:*:w-full', settled && 'opacity-0')}>
          {action}
        </div>
        <div className="relative z-[1] flex w-8 shrink-0 justify-end">{control}</div>
      </div>
    </motion.li>
  );
}

/** 失败了多少次，点开是这些调用。 */
const FailedCalls = ({ to, children }: { to: string; children: ReactNode }) => (
  <Link
    to={`/logs?status=failed&${to}`}
    className="rounded-sm outline-none hover:text-foreground hover:underline hover:underline-offset-4 focus-visible:ring-2 focus-visible:ring-ring"
  >
    {children}
  </Link>
);

function ConnectionItem({ item }: { item: ItemOf<'connection'> }) {
  const { queue, onOpen } = useDesk();
  const { account, recent, lamp } = item;
  const errorText = useErrorText();
  const { label, translate } = resolveConnectionLabel(account);
  const site = siteBeside(label, account.site.name);
  const full = errorText(connectionProblem(account));
  const { checkedAt } = account.runtimeHealth;
  const busy = queue.busy(item);
  const control = queue.switchOf(item);
  return (
    <Row
      item={item}
      icon={<Cable />}
      kind="连接"
      name={<span translate={translate ? undefined : 'no'} title={label}>{label}</span>}
      reason={lamp === 'error' || account.hasModelKey === false ? <span translate="no" title={full}>{shortReason(full)}</span> : '经常失败'}
      facts={[
        recent.failed > 0 && (
          <FailedCalls to={`accountId=${account.id}`}>{`最近 ${recent.calls} 次调用失败 ${recent.failed} 次`}</FailedCalls>
        ),
        site && <span translate="no">{site}</span>,
      ]}
      time={checkedAt && <TimeAgo value={checkedAt} label="检查时间" />}
      action={account.hasModelKey === false ? (
        <Button asChild size="xs" variant="secondary">
          <Link to={createModelKeyPath(account.id)}>新建或粘贴</Link>
        </Button>
      ) : needsCredentialRepair(account) ? (
        <Button size="xs" variant="secondary" onClick={() => onOpen(item)}>
          {account.oauthProvider ? '重新授权' : '更新凭据'}
        </Button>
      ) : (
        <Button size="xs" variant="secondary" disabled={busy} onClick={() => queue.check(account)}>
          {busy ? '正在检测' : '重新检测'}
        </Button>
      )}
      control={control && <Switch size="sm" aria-label={`启用连接 ${label}`} {...control} />}
    />
  );
}

const KEY_REASONS: Record<KeyLimit, Record<'error' | 'warn', string>> = {
  expiry: { error: '已过期', warn: '快到期了' },
  cost: { error: '额度已用完', warn: '额度快用完了' },
  requests: { error: '请求次数已用完', warn: '请求次数快用完了' },
};

function KeyItem({ item }: { item: ItemOf<'key'> }) {
  const { queue } = useDesk();
  const { language } = useI18n();
  const { key, limit, lamp } = item;
  const control = queue.switchOf(item);
  const spends = limit === 'cost';
  const [used, max] = spends ? [key.usedCost, key.maxCost ?? 0] : [key.usedRequests, key.maxRequests ?? 0];
  const amount = (value: number) => (spends ? formatUsd(value, { compact: true }) : formatInteger(value));
  const field = spends ? 'maxCost' : 'maxRequests';

  const later = (days: number): RowAction => {
    const from = Math.max(Date.now(), parseServerUtcDateTime(key.expiresAt)?.getTime() ?? 0);
    const expiresAt = new Date(from + days * DAY).toISOString();
    return {
      label: `延长 ${days} 天`,
      note: formatDayLabel(expiresAt, language),
      onSelect: () => queue.editKey(key, '没有延长', { expiresAt }),
    };
  };
  const items: RowAction[] = limit === 'expiry'
    ? [
      ...[7, 30, 90].map(later),
      { label: '永不过期', onSelect: () => queue.editKey(key, '没有延长', { expiresAt: null }) },
    ]
    : [
      ...higherLimits(max, used, limit).map((value): RowAction => ({
        label: `提高到 ${spends ? formatUsd(value, { compact: true }) : `${formatInteger(value)} 次`}`,
        onSelect: () => queue.editKey(key, '没有提高', { [field]: value }),
      })),
      { label: spends ? '不限额度' : '不限次数', onSelect: () => queue.editKey(key, '没有提高', { [field]: null }) },
      {
        label: '重置用量',
        onSelect: () => queue.resetKey(key),
        confirm: {
          title: <>重置 <span translate="no">{key.name}</span> 的用量？</>,
          description: '已用额度和请求次数归零，历史日志保留。重置后不能恢复。',
          confirmLabel: '重置用量',
        },
      },
    ];
  const label = limit === 'expiry' ? '延长' : spends ? '提高额度' : '提高次数';
  return (
    <Row
      item={item}
      icon={<KeyRound />}
      kind="密钥"
      name={<span translate="no" title={key.name}>{key.name}</span>}
      reason={KEY_REASONS[limit][lamp]}
      facts={[
        limit !== 'expiry' && `${amount(used)} / ${amount(max)}`,
        key.lastUsedAt && `最近使用 ${formatRelativeTime(key.lastUsedAt, language)}`,
      ]}
      time={limit === 'expiry' && key.expiresAt && <TimeAgo value={key.expiresAt} label="到期时间" />}
      action={(
        <RowMenu
          name={key.name}
          items={items}
          trigger={(
            <Button size="xs" variant="secondary" disabled={queue.busy(item)} className="pr-2">
              {label}
              <ChevronDown aria-hidden="true" />
            </Button>
          )}
        />
      )}
      control={control && <Switch size="sm" aria-label={`启用密钥 ${key.name}`} {...control} />}
    />
  );
}

function ModelItem({ item }: { item: ItemOf<'model'> }) {
  const { model, failed, lastAt, route } = item;
  const to = route ? `/routes?edit=${route.id}` : `/routes?create=1&model=${encodeURIComponent(model)}`;
  return (
    <Row
      item={item}
      icon={<BrandAvatar model={model} size={16} />}
      kind="模型"
      name={<span translate="no" title={model}>{model}</span>}
      to={to}
      reason={!route ? '没有路由' : route.enabled === false ? '路由已停用' : '路由里没有可用的通道'}
      facts={[<FailedCalls to={`q=${encodeURIComponent(model)}`}>{`近 24 小时失败 ${formatInteger(failed)} 次`}</FailedCalls>]}
      time={lastAt && <TimeAgo value={lastAt} label="最近一次失败" />}
      action={(
        <Button asChild size="xs" variant="secondary">
          <Link to={to}>{route ? '检查路由' : '新建路由'}</Link>
        </Button>
      )}
    />
  );
}

/** 需要处理的事，每件一行。标题旁边的大灯是这些小灯的总和。 */
export function AttentionList(desk: Desk) {
  const { queue } = desk;
  const { t } = useI18n();
  const [all, setAll] = useState(false);
  const items = queue.known ? queue.items : [];
  const shown = all || items.length <= SHOWN + 1 ? items : items.slice(0, SHOWN);
  const rest = items.slice(shown.length);
  return (
    <DeskContext.Provider value={desk}>
      {/* 没有事时一点地方也不占。最后一件修好以后，跟着那一行一起收。 */}
      <section
        aria-label={t('需要处理')}
        className={cn(
          '@container/queue [transition:margin_0.42s_cubic-bezier(0.16,1,0.3,1)]',
          items.length > 0 || queue.checkError ? '-mt-2 mb-8' : 'mb-0 delay-[900ms]',
        )}
      >
        {queue.checkError && (
          <RowFailure
            failure={{ what: '未能核对待处理事项', error: queue.checkError, retry: queue.retryChecks }}
            className="py-2 text-sm"
          />
        )}
        {/* 各列的宽度由几行一起决定，名称短时后面的话就跟得近。 */}
        <ul className="@2xl/queue:grid @2xl/queue:grid-cols-[auto_auto_fit-content(16rem)_minmax(0,1fr)_auto_auto_auto] @2xl/queue:gap-x-3">
          <AnimatePresence custom={queue.isSolved}>
            {shown.map((item) => (
              item.kind === 'connection' ? <ConnectionItem key={item.id} item={item} />
                : item.kind === 'key' ? <KeyItem key={item.id} item={item} />
                  : <ModelItem key={item.id} item={item} />
            ))}
          </AnimatePresence>
        </ul>
        {rest.length > 0 && (
          <button
            type="button"
            onClick={() => setAll(true)}
            className="cb-line cb-muted -mx-3 flex min-h-10 w-[calc(100%+1.5rem)] cursor-pointer items-center gap-3 px-3 text-left text-xs outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <LampRow items={rest.map(({ id, lamp }) => ({ id, name: id, state: lamp, status: '' }))} max={12} />
            {`还有 ${rest.length} 件`}
          </button>
        )}
      </section>
    </DeskContext.Provider>
  );
}
