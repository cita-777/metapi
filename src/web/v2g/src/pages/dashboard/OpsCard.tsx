import { Link } from 'react-router-dom';
import { ArrowRight, Zap } from 'lucide-react';
import { useErrorText } from '@/components/shared/ErrorText';
import { LampRow, type LampItem, type LampState } from '@/components/shared/Lamps';
import { Money } from '@/components/shared/Money';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/controls';
import { CorbelSegmented } from '@/components/ui/corbel-dashboard';
import { cn } from '@/lib/utils';
import { resolveConnectionLabel, siteBeside } from '../../../../domain/connectionLabel';
import { formatDurationMs, formatInteger, formatTimeLocal } from '../../../../domain/displayFormat';
import { useI18n } from '../../../../i18n';
import {
  connectionKind,
  connectionLamp,
  connectionProblem,
  connectionStatus,
  shortReason,
} from '../management/connectionState';
import { editConnectionPath } from '../management/siteSetup';
import type { ConnectionSwitches } from '../management/useConnectionSwitches';
import { CardLine } from './CardLine';
import { ChartCard } from './ChartCard';
import {
  probeTarget,
  siteHealth,
  SLOW_LATENCY_MS,
  troubleFirst,
  type DashboardChannelScope,
  type DashboardProjection,
} from './dashboardPresentation';
import type { Probes } from './useProbes';

export const OPS_LISTS = ['sites', 'connections'] as const;
type OpsList = (typeof OPS_LISTS)[number];

const LIST_LABELS: Record<OpsList, string> = { sites: '站点', connections: '连接' };
/** 卡片里先列几行，其余的展开看。 */
const SHOWN = 6;

type SiteRow = DashboardProjection['siteRows'][number];
type ConnectionRow = DashboardProjection['connections'][number];

function Problem({ lamp, text }: { lamp: LampState; text: string }) {
  const errorText = useErrorText();
  const full = errorText(text);
  return (
    <span
      translate="no"
      title={full}
      className={cn(lamp === 'error' && 'text-[var(--cb-down)]', lamp === 'warn' && 'text-[var(--cb-warn)]')}
    >
      {shortReason(full)}
    </span>
  );
}

const average = (latency: number) =>
  Number.isFinite(latency) && <span title="24h 平均耗时">{formatDurationMs(latency)}</span>;

function SiteLine({ row: { site, accounts, stats }, index, probes }: { row: SiteRow; index: number; probes: Probes }) {
  const target = probeTarget(accounts);
  const { busy, passed, error } = (target && probes.probeOf(target)) ?? {};
  const health = siteHealth(site, accounts);
  // 刚测过的比记下来的状态新。
  const lamp = error ? 'error' : passed ? ((passed.latency ?? 0) > SLOW_LATENCY_MS ? 'warn' : 'on') : health.lamp;
  return (
    <CardLine
      to={accounts.every((account) => account.oauthProvider) ? `/oauth?siteId=${site.id}` : `/sites?siteId=${site.id}`}
      index={index}
      lamp={lamp}
      waiting={busy}
      dim={health.lamp === 'off'}
      name={<span translate="no" title={site.name}>{site.name}</span>}
      value={Number.isFinite(stats.totalBalance) && <Money value={stats.totalBalance} compact />}
      note={health.problem && !passed
        ? <Problem lamp={lamp} text={health.problem} />
        : <span title="近 24 小时">{`${formatInteger(stats.calls)} 次调用`}</span>}
      aside={busy ? '测速中' : passed && passed.latency !== null ? (
        <span
          key={passed.at}
          title={`${formatTimeLocal(passed.at)} 用 ${passed.model} 测出的耗时`}
          className="text-[var(--cb-text)] animate-in fade-in duration-300"
        >
          {formatDurationMs(passed.latency)}
        </span>
      ) : average(stats.avgLatencyMs)}
      failure={target && error ? { what: '没有通过', error, retry: () => probes.probe([target]) } : undefined}
      control={target ? (
        <Button
          aria-label={`测速 ${site.name}`}
          title="测速"
          onClick={() => probes.probe([target])}
          disabled={busy}
          variant="ghost"
          size="icon-xs"
          className="cb-reveal -mr-2"
        >
          <Zap aria-hidden="true" />
        </Button>
      ) : null}
    />
  );
}

function ConnectionLine({ row: { account, latency }, power }: { row: ConnectionRow; power: ConnectionSwitches }) {
  const lamp = connectionLamp(account);
  const problem = connectionProblem(account);
  const reading = power.models.isReading(account);
  const { label, translate } = resolveConnectionLabel(account);
  const site = siteBeside(label, account.site.name);
  return (
    <CardLine
      to={account.oauthProvider ? `/oauth?edit=${account.id}` : editConnectionPath(account.id)}
      lamp={lamp}
      waiting={reading}
      dim={lamp === 'off'}
      name={<span translate={translate ? undefined : 'no'} title={label}>{label}</span>}
      value={account.balance !== null && <Money value={account.balance} compact />}
      note={reading ? '正在读取模型…' : problem ? (
        <>
          <Problem lamp={lamp} text={problem} />
          {account.status === 'expired' && (
            <span className="ml-2 font-semibold text-[var(--cb-text)] underline underline-offset-4">
              {account.oauthProvider ? '重新授权' : '更新凭据'}
            </span>
          )}
        </>
      ) : site ? <span translate="no" title={site}>{site}</span> : connectionKind(account)}
      aside={average(latency)}
      failure={power.failure(account)}
      control={<Switch size="sm" aria-label={`启用连接 ${label}`} {...power.propsOf(account)} />}
    />
  );
}

/** 没列出来的那些，各是一盏灯，点开去看全部。 */
function MoreLine({ to, lamps, label }: { to: string; lamps: Pick<LampItem, 'id' | 'name' | 'state' | 'status'>[]; label: string }) {
  return (
    <Link
      to={to}
      className="cb-line cb-muted -mx-3 mt-1 flex min-h-10 items-center gap-3 px-3 text-xs outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      <LampRow items={lamps} max={12} />
      <span>{label}</span>
      <ArrowRight className="ml-auto size-3.5 shrink-0" aria-hidden="true" />
    </Link>
  );
}

/** 用得最多的几个站点，或者最需要处理的几个连接。 */
export function OpsCard({ projection, scope, list, onList, power, probes, className }: {
  projection: DashboardProjection;
  scope: DashboardChannelScope;
  list: OpsList;
  onList: (list: OpsList) => void;
  power: ConnectionSwitches;
  probes: Probes;
  className?: string;
}) {
  const { t } = useI18n();
  const errorText = useErrorText();
  const { siteRows } = projection;
  const connections = troubleFirst(projection.connections, ({ account }) => connectionLamp(power.placed(account)));
  const targets = siteRows.slice(0, SHOWN).flatMap(({ accounts }) => probeTarget(accounts) ?? []);
  const all = scope === 'oauth' ? '/oauth' : '/sites';
  return (
    <ChartCard
      index={3}
      title="站点与连接"
      className={className}
      controls={
        <>
          {list === 'sites' && targets.length > 0 && (
            <Button onClick={() => probes.probe(targets)} loading={probes.busy} variant="ghost" size="sm">
              <Zap aria-hidden="true" />
              全部测速
            </Button>
          )}
          <CorbelSegmented
            small
            label="站点与连接"
            items={OPS_LISTS.map((id) => ({ id, label: LIST_LABELS[id] }))}
            value={list}
            onChange={onList}
          />
        </>
      }
    >
      {list === 'sites' ? (
        <>
          <ul>
            {siteRows.slice(0, SHOWN).map((row, index) => (
              <SiteLine key={row.site.id} row={row} index={index} probes={probes} />
            ))}
          </ul>
          {siteRows.length > SHOWN && (
            <MoreLine
              to={all}
              label={`还有 ${siteRows.length - SHOWN} 个站点`}
              lamps={siteRows.slice(SHOWN).map(({ site, accounts }) => {
                const { lamp, problem } = siteHealth(site, accounts);
                return { id: String(site.id), name: site.name, state: lamp, status: problem ? errorText(problem) : t('可用') };
              })}
            />
          )}
        </>
      ) : (
        <>
          <ul>
            {connections.slice(0, SHOWN).map((row) => (
              <ConnectionLine key={row.account.id} row={row} power={power} />
            ))}
          </ul>
          {connections.length > SHOWN && (
            <MoreLine
              to={all}
              label={`还有 ${connections.length - SHOWN} 个连接`}
              lamps={connections.slice(SHOWN).map(({ account }) => ({
                id: String(account.id),
                name: account.displayName,
                state: connectionLamp(account),
                status: errorText(connectionStatus(account)),
              }))}
            />
          )}
        </>
      )}
    </ChartCard>
  );
}
