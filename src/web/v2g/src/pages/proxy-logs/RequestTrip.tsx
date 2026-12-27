import type { CSSProperties, ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { EnumLabel } from '@/components/shared/EnumLabel';
import { ErrorText } from '@/components/shared/ErrorText';
import type { LampState } from '@/components/shared/Lamps';
import { parseProxyLogMetadata } from '../../../../../shared/proxyLogMeta.js';
import type { InsightLog } from '../../../../api';
import { resolveLogConnectionLabel, siteBeside } from '../../../../domain/connectionLabel';
import { formatCompactNumber, formatDurationMs } from '../../../../domain/displayFormat';
import { editConnectionPath } from '../management/siteSetup';
import { failureOf, hadNoChannel, latencyLevel, logLamp } from './logPresentation';
import { Streak } from './Streak';

type Accounts = Parameters<typeof resolveLogConnectionLabel>[1];

const LINK = 'underline decoration-[var(--cb-line-2)] underline-offset-4 hover:decoration-current';

/** 一条线多长。慢的长一些，但不按比例：几十毫秒和几分钟的都要放得下。 */
const lengthOf = (ms: number | null) => 104 + latencyLevel(ms) * 148;

/** 线上的一段。wait 是细线，在等；run 是粗线，在输出；stop 是走不通，末端有一道横杠。 */
function Leg({ line, long, mark, children }: {
  line?: 'wait' | 'run' | 'fade' | 'stop';
  long?: number;
  mark?: 'ask' | 'hop';
  children: ReactNode;
}) {
  return (
    <div
      data-line={line}
      className="cb-trip-leg"
      style={long === undefined ? undefined : ({ '--long': `${Math.round(long)}px` } as CSSProperties)}
    >
      {mark && <span aria-hidden="true" data-mark={mark} className="cb-trip-mark" />}
      {children}
    </div>
  );
}

/** 站在线上的一个名字：谁在用，或者哪条连接。 */
function Stop({ name, beside, end }: { name: ReactNode; beside?: ReactNode; end?: ReactNode }) {
  return (
    <p className="flex min-h-6 items-baseline gap-2 leading-6">
      <span className="min-w-0 truncate font-semibold">{name}</span>
      {/* 先放下名称，站点用剩下的地方。 */}
      {beside && <span className="cb-faint min-w-12 flex-1 truncate text-xs">{beside}</span>}
      {end && <span className="cb-muted ml-auto shrink-0 pl-2 text-xs">{end}</span>}
    </p>
  );
}

/** 一段路花了多久。 */
function Timed({ label, note, ms }: { label: ReactNode; note?: ReactNode; ms: number | null }) {
  return (
    <p className="my-auto flex items-baseline gap-3 py-1 text-control">
      <span className="cb-muted">{label}</span>
      {note && <span className="cb-faint text-xs tabular-nums">{note}</span>}
      {ms !== null && <span className="ml-auto font-medium tabular-nums">{formatDurationMs(ms)}</span>}
    </p>
  );
}

/** 正在看的这一次尝试：哪条连接，等了多久，输出了多久。没成的写上游说了什么。 */
function Hop({ log, state, accounts, asked }: {
  log: InsightLog;
  state: LampState;
  accounts: Accounts;
  /** 客户端调用的接口。上游用的是同一个时不再写一遍。 */
  asked: string | null;
}) {
  const connection = resolveLogConnectionLabel(log, accounts);
  const site = siteBeside(connection.label, log.siteName);
  const meta = parseProxyLogMetadata(log.errorMessage ?? '');
  const translated = meta.upstreamPath !== null && meta.upstreamPath !== asked;
  const mapped = log.modelActual && log.modelRequested && log.modelActual !== log.modelRequested;
  const head = (
    <>
      <Stop
        name={
          log.accountId ? (
            <Link to={editConnectionPath(log.accountId)} translate={connection.translate ? undefined : 'no'} className={LINK}>
              {connection.label}
            </Link>
          ) : (
            <span translate={connection.translate ? undefined : 'no'}>{connection.label}</span>
          )
        }
        beside={site && <span translate="no">{site}</span>}
        end={log.accessType !== 'unknown' && <EnumLabel kind="accessType" value={log.accessType} />}
      />
      {mapped && (
        <p className="cb-muted text-xs leading-5 break-words">
          实际模型 <span translate="no">{log.modelActual}</span>
        </p>
      )}
      {translated && (
        <p className="cb-muted text-xs leading-5 break-all">
          转成 <span translate="no">{meta.upstreamPath}</span>
        </p>
      )}
    </>
  );
  const { latencyMs, firstByteLatencyMs, completionTokens } = log;
  const long = lengthOf(latencyMs);
  if (state === 'error' || state === 'warn') {
    return (
      <Leg line="stop" mark="hop">
        {head}
        <Timed label={log.httpStatus ? `HTTP ${log.httpStatus}` : '没有收到状态码'} ms={latencyMs} />
        {meta.messageText && (
          <p className="text-control leading-relaxed break-words">
            <ErrorText error={meta.messageText} status={log.httpStatus} expandable />
          </p>
        )}
        {log.accountId && <Streak of={{ accountId: log.accountId }} here={log.id} className="mt-3" />}
      </Leg>
    );
  }
  const end = state === 'off' ? 'fade' : 'run';
  const output = log.isStream === null ? '输出' : log.isStream ? '流式输出' : '非流式输出';
  // 没有首字时间的只画一段：非流式的，和早期的日志。
  if (!latencyMs || !firstByteLatencyMs || firstByteLatencyMs >= latencyMs) {
    return (
      <Leg line={end} mark="hop" long={long}>
        {head}
        <Timed label={output} ms={latencyMs} />
      </Leg>
    );
  }
  const running = latencyMs - firstByteLatencyMs;
  const speed = completionTokens && running >= 100 ? completionTokens / (running / 1000) : 0;
  return (
    <>
      <Leg line="wait" mark="hop" long={(long * firstByteLatencyMs) / latencyMs}>
        {head}
        <Timed label="首字" ms={firstByteLatencyMs} />
      </Leg>
      <Leg line={end} long={(long * running) / latencyMs}>
        <Timed label={output} note={speed >= 1 && `每秒 ${formatCompactNumber(Math.round(speed))} Token`} ms={running} />
      </Leg>
    </>
  );
}

/** 同一次请求的另一次尝试，点开看它的记录。 */
function OtherHop({ log, state, accounts, onOpen }: {
  log: InsightLog;
  state: LampState;
  accounts: Accounts;
  onOpen: () => void;
}) {
  const connection = resolveLogConnectionLabel(log, accounts);
  const site = siteBeside(connection.label, log.siteName);
  const failure = failureOf({ ...log, status: state === 'warn' ? 'retried' : log.status });
  return (
    <Leg line={failure ? 'stop' : 'run'} mark="hop" long={failure ? undefined : 56}>
      <button
        type="button"
        onClick={onOpen}
        className="-mx-3 -my-1.5 grid cursor-pointer gap-0.5 rounded-[14px] px-3 py-1.5 text-left outline-none hover:bg-[var(--cb-surface-2)] focus-visible:ring-2 focus-visible:ring-ring"
      >
        <Stop
          name={<span translate={connection.translate ? undefined : 'no'}>{connection.label}</span>}
          beside={site && <span translate="no">{site}</span>}
        />
        <span className="flex items-baseline justify-between gap-3 text-control">
          <span className="cb-muted">{failure ? failure.short : '成功'}</span>
          <span className="cb-muted tabular-nums">{formatDurationMs(log.latencyMs)}</span>
        </span>
      </button>
    </Leg>
  );
}

/**
 * 一次请求走过的路，从上到下就是时间：谁在用，换过哪几条连接，等了多久，输出了多久。
 * attempts 是同一次请求的几次尝试，log 是正在看的那一次。
 */
export function RequestTrip({ log, attempts, asker, client, accounts, drawn, onOpen }: {
  log: InsightLog;
  attempts: readonly InsightLog[];
  /** 哪把密钥在用。 */
  asker: ReactNode;
  client: ReactNode;
  accounts: Accounts;
  /** 从上到下画出来。 */
  drawn: boolean;
  onOpen: (id: number) => void;
}) {
  const asked = parseProxyLogMetadata(log.errorMessage ?? '').downstreamPath;
  // 前面有几次没有对上记录。
  const untold = attempts[0]?.retryCount ?? 0;
  const stranded = hadNoChannel(log);
  return (
    <ol aria-label="这次请求经过的路" data-drawn={drawn || undefined} className="cb-trip">
      <li data-state={stranded ? 'error' : undefined}>
        <Leg line={stranded ? 'stop' : undefined} mark="ask">
          <Stop name={asker} end={client} />
          {asked && <p translate="no" className="cb-muted text-xs leading-5 break-all">{asked}</p>}
          {untold > 0 && <p className="cb-muted text-xs leading-5">{`之前还试过 ${untold} 次`}</p>}
          {stranded && <Timed label={log.httpStatus ? `HTTP ${log.httpStatus}` : '没有选到连接'} ms={log.latencyMs} />}
        </Leg>
      </li>
      {!stranded &&
        attempts.map((attempt, index) => {
          const state = index < attempts.length - 1 ? 'warn' : logLamp(attempt);
          return (
            <li key={index} data-state={state} aria-current={(attempts.length > 1 && attempt.id === log.id) || undefined}>
              {attempt.id === log.id ? (
                <Hop log={log} state={state} accounts={accounts} asked={asked} />
              ) : (
                <OtherHop log={attempt} state={state} accounts={accounts} onOpen={() => onOpen(attempt.id)} />
              )}
            </li>
          );
        })}
    </ol>
  );
}
