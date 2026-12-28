import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import {
  Cable,
  FlaskConical,
  GitBranch,
  KeyRound,
  Layers3,
  ScrollText,
  Zap,
  type LucideIcon,
} from 'lucide-react';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { useErrorText } from '@/components/shared/ErrorText';
import { LineLamp } from '@/components/shared/Lamps';
import { RowFailure } from '@/components/shared/RowFailure';
import { Switch } from '@/components/ui/controls';
import { PopoverTitle } from '@/components/ui/overlays';
import { cn } from '@/lib/utils';
import type { InsightLog } from '../../../../api';
import { siteBeside } from '../../../../domain/connectionLabel';
import { formatCompactUsd, formatDurationMs, formatInteger, formatTimeLocal, formatUsd } from '../../../../domain/displayFormat';
import { connectionKind, connectionLamp, connectionProblem } from '../management/connectionState';
import type { ManagementAccount, ManagementDownstreamKey } from '../management/resourceQueries';
import { editConnectionPath } from '../management/siteSetup';
import type { ConnectionSwitches } from '../management/useConnectionSwitches';
import { failureOf, logLamp } from '../proxy-logs/logPresentation';
import { REST, type Side } from './boardLayout';
import type { Probes } from './useProbes';

/** 总机上的名称。自己写的文字要翻译，名称不翻译。 */
export interface Name {
  text: string;
  translate?: boolean;
}

export function Named({ name, className }: { name: Name; className?: string }) {
  return (
    <span translate={name.translate ? undefined : 'no'} title={name.text} className={className}>
      {name.text}
    </span>
  );
}

const ROW =
  'cb-line -mx-2 flex min-h-9 items-center gap-2.5 px-2 text-left text-control outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-60';

function Go({ to, icon: Icon, children, aside }: { to: string; icon?: LucideIcon; children: ReactNode; aside?: ReactNode }) {
  return (
    <Link to={to} className={ROW}>
      {Icon && <Icon className="cb-faint size-4 shrink-0" aria-hidden="true" />}
      <span className="min-w-0 flex-1 truncate">{children}</span>
      {aside && <span className="cb-faint shrink-0 text-xs tabular-nums">{aside}</span>}
    </Link>
  );
}

function Head({ icon, name, control, children }: { icon?: ReactNode; name: Name; control?: ReactNode; children?: ReactNode }) {
  return (
    <header className="flex items-start gap-2.5">
      {icon}
      <div className="min-w-0 flex-1">
        <PopoverTitle className="text-sm font-semibold break-words">
          <span translate={name.translate ? undefined : 'no'}>{name.text}</span>
        </PopoverTitle>
        {children && <p className="cb-muted mt-0.5 text-xs text-balance">{children}</p>}
      </div>
      {control}
    </header>
  );
}

/** 这些请求失败最多的原因，和该怎么办。 */
function MainReason({ logs }: { logs: readonly InsightLog[] }) {
  const reasons = new Map<string, { hint: string; count: number }>();
  for (const log of logs) {
    const failure = logLamp(log) === 'off' ? null : failureOf(log);
    if (failure) reasons.set(failure.short, { hint: failure.hint, count: (reasons.get(failure.short)?.count ?? 0) + 1 });
  }
  const [main] = [...reasons].sort((a, b) => b[1].count - a[1].count);
  if (!main) return null;
  const [short, { hint, count }] = main;
  return (
    <div className="rounded-xl bg-[var(--cb-surface-2)] px-3 py-2.5 text-xs">
      <p className="flex justify-between gap-3 text-control font-semibold text-[var(--cb-down)]">
        <span>{short}</span>
        <span className="tabular-nums">{formatInteger(count)}</span>
      </p>
      {hint && <p className="cb-muted mt-0.5 text-balance">{hint}</p>}
    </div>
  );
}

function ConnectionCard({ account, name, logs, power, probes }: {
  account: ManagementAccount;
  name: Name;
  logs: readonly InsightLog[];
  power: ConnectionSwitches;
  probes: Probes;
}) {
  const errorText = useErrorText();
  const { busy, passed, error } = probes.probeOf(account) ?? {};
  const failure = power.failure(account) ?? (error ? { what: '没有通过', error, retry: () => probes.probe([account]) } : undefined);
  const lamp = connectionLamp(account);
  const problem = connectionProblem(account);
  const reading = power.models.isReading(account);
  const site = siteBeside(name.text, account.site.name);
  return (
    <>
      <Head
        name={name}
        icon={<span className="flex h-5 items-center"><LineLamp state={lamp} waiting={reading || busy} /></span>}
        control={<Switch size="sm" aria-label={`启用连接 ${name.text}`} {...power.propsOf(account)} />}
      >
        {reading ? '正在读取模型…' : problem ? (
          <span translate="no" className={cn(lamp === 'error' && 'text-[var(--cb-down)]', lamp === 'warn' && 'text-[var(--cb-warn)]')}>
            {errorText(problem)}
          </span>
        ) : lamp === 'off' ? '已停用' : site ? <span translate="no">{site}</span> : connectionKind(account)}
      </Head>
      {failure && <RowFailure failure={failure} />}
      {!problem && <MainReason logs={logs} />}
      <nav aria-label={name.text} className="grid">
        <button type="button" disabled={busy} onClick={() => probes.probe([account])} className={cn(ROW, 'cursor-pointer')}>
          <Zap className="cb-faint size-4 shrink-0" aria-hidden="true" />
          <span className="min-w-0 flex-1">测速</span>
          <span className="cb-faint shrink-0 text-xs tabular-nums" aria-live="polite">
            {busy ? '测速中' : passed && (
              <span title={`${formatTimeLocal(passed.at)} 用 ${passed.model} 测出的耗时`} className="font-semibold text-[var(--cb-text)]">
                {passed.latency === null ? '通过' : formatDurationMs(passed.latency)}
              </span>
            )}
          </span>
        </button>
        <Go to={`/logs?accountId=${account.id}`} icon={ScrollText}>查看日志</Go>
        <Go to={account.oauthProvider ? `/oauth?edit=${account.id}` : editConnectionPath(account.id)} icon={Cable}>
          {account.status === 'expired' ? (account.oauthProvider ? '重新授权' : '更新凭据') : '打开连接'}
        </Go>
      </nav>
    </>
  );
}

/** 点开一个插座：它怎么了，能马上做什么。用量已经写在总机上面，这里不再重复。 */
export function SocketCard({ side, id, name, logs, merged, accounts, keys, power, probes }: {
  side: Side;
  id: string;
  name: Name;
  logs: readonly InsightLog[];
  merged: readonly { id: string; calls: number; name: Name }[];
  accounts: readonly ManagementAccount[];
  keys: readonly ManagementDownstreamKey[] | null;
  power: ConnectionSwitches;
  probes: Probes;
}) {
  if (id === REST)
    return (
      <>
        <Head name={{ text: '其余', translate: true }} />
        <nav aria-label="其余" className="grid max-h-80 overflow-y-auto">
          {merged.map((item) => (
            <Go key={item.id} to={logsOf(side, item.id)} aside={formatInteger(item.calls)}>
              <Named name={item.name} />
            </Go>
          ))}
        </nav>
      </>
    );
  if (side === 'connection') {
    const account = accounts.find((item) => String(item.id) === id);
    if (account) return <ConnectionCard account={account} name={name} logs={logs} power={power} probes={probes} />;
  }
  if (side === 'model') {
    const query = encodeURIComponent(id);
    return (
      <>
        <Head name={name} icon={<BrandAvatar model={id} size={20} />} />
        <MainReason logs={logs} />
        <nav aria-label={name.text} className="grid">
          <Go to={logsOf(side, id)} icon={ScrollText}>查看日志</Go>
          {!name.translate && (
            <>
              <Go to={`/routes?model=${query}`} icon={GitBranch}>查看路由</Go>
              <Go to={`/models?inspect=${query}`} icon={Layers3}>模型详情</Go>
              <Go to={`/playground?model=${query}`} icon={FlaskConical}>试用</Go>
            </>
          )}
        </nav>
      </>
    );
  }
  const key = side === 'key' ? keys?.find((item) => String(item.id) === id) : undefined;
  return (
    <>
      <Head name={name}>
        {key && (key.maxCost !== null ? (
          <span title={`${formatUsd(key.usedCost)} / ${formatUsd(key.maxCost)}`}>
            {`已用 ${formatCompactUsd(key.usedCost)}，上限 ${formatCompactUsd(key.maxCost)}`}
          </span>
        ) : (
          <span translate="no" className="font-mono">{key.keyMasked}</span>
        ))}
      </Head>
      <MainReason logs={logs} />
      <nav aria-label={name.text} className="grid">
        <Go to={logsOf(side, id)} icon={ScrollText}>查看日志</Go>
        {key && <Go to={`/downstream-keys?edit=${key.id}`} icon={KeyRound}>打开密钥</Go>}
      </nav>
    </>
  );
}

/** 这个插座上的请求在日志里怎么筛。没有编号的只能看全部。 */
function logsOf(side: Side, id: string): string {
  if (side === 'model') return id === '?' ? '/logs' : `/logs?q=${encodeURIComponent(id)}`;
  if (!Number(id)) return '/logs';
  return side === 'key' ? `/logs?keyId=${id}` : `/logs?accountId=${id}`;
}
