import {
  memo,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type PointerEvent,
  type ReactNode,
} from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Ellipsis } from 'lucide-react';
import { BigNumber } from '@/components/shared/BigNumber';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { ErrorText } from '@/components/shared/ErrorText';
import { LampBoard, type LampState } from '@/components/shared/Lamps';
import type { PiState } from '@/components/shared/PiMascot';
import { Button } from '@/components/ui/button';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/overlays';
import { cn } from '@/lib/utils';
import type { InsightLog } from '../../../../api';
import { resolveConnectionLabel, resolveLogConnectionLabel } from '../../../../domain/connectionLabel';
import {
  formatCompactUsd,
  formatDateTimeMinuteLocal,
  formatDurationMs,
  formatInteger,
  formatTimeLocal,
} from '../../../../domain/displayFormat';
import { connectionLamp } from '../management/connectionState';
import type { ManagementAccount, ManagementDownstreamKey } from '../management/resourceQueries';
import type { ConnectionSwitches } from '../management/useConnectionSwitches';
import { deletedKeyLabel, failureOf, hadNoChannel, latencyLevel, logLamp } from '../proxy-logs/logPresentation';
import { logsPath, type LogView } from '../proxy-logs/useLogFilters';
import {
  arrange,
  nearest,
  REST,
  SIDES,
  threadPath,
  type Board,
  type BoardSize,
  type Call,
  type Columns,
  type Side,
  type Socket,
  type Thread,
} from './boardLayout';
import type { DashboardChannelScope } from './dashboardPresentation';
import { Operator } from './Operator';
import { Named, SocketCard, type Name } from './SocketCard';
import type { Probes } from './useProbes';
import type { useRecentCalls } from './useRecentCalls';

/** 插座条的宽度。 */
const PLUG = 3;
/** 没有记录下来的编号。 */
const UNKNOWN = '?';
/** 用全局访问令牌调用的，日志里没有密钥。 */
const GLOBAL = '0';

const OUTCOMES: readonly { lamp: LampState; label: string; view: LogView }[] = [
  { lamp: 'on', label: '成功', view: 'success' },
  { lamp: 'warn', label: '换过通道', view: 'retried' },
  { lamp: 'error', label: '失败', view: 'failed' },
  { lamp: 'off', label: '客户端断开', view: 'stopped' },
];

const COLUMNS: Record<Side, { label: string; to: string }> = {
  key: { label: '密钥', to: '/downstream-keys' },
  model: { label: '模型', to: '/models' },
  connection: { label: '连接', to: '/sites' },
};

const toCall = (log: InsightLog): Call => ({
  id: log.id,
  lamp: logLamp(log),
  plugs: {
    key: String(log.downstreamApiKeyId ?? GLOBAL),
    model: log.modelRequested || log.modelActual || UNKNOWN,
    connection: hadNoChannel(log) ? null : String(log.accountId ?? UNKNOWN),
  },
});

/** 正在看的是哪一部分：一次请求、一个插座，或者一种结果。 */
type Focus =
  | { kind: 'call'; id: number }
  | { kind: 'socket'; side: Side; id: string }
  | { kind: 'outcome'; lamp: LampState };

const sameFocus = (a: Focus | null, b: Focus | null) => a === b || JSON.stringify(a) === JSON.stringify(b);

/** 三列各多宽。放不下时模型只剩图标。 */
function layoutFor(width: number, grain: number): { columns: Columns; size: BoardSize; narrow: boolean } {
  const [key, model, connection] = width < 560 ? [80, 36, 96] : width < 900 ? [128, 172, 156] : [176, 224, 200];
  const from = key;
  const to = width - connection;
  const middle = (from + to) / 2;
  return {
    columns: { x: [from, Math.round(middle - model / 2), Math.round(middle + model / 2), to] },
    size: { limit: width < 560 ? 6 : 7, slot: 30, gap: 10, pad: 4, minHeight: 200, maxHeight: 330, grain },
    narrow: width < 560,
  };
}

/** 画布多宽，屏幕上最小的一格是多少像素。拖到另一块屏幕时窗口会重新排版，跟着再量一次。 */
function useCanvas(fallback: number) {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(fallback);
  const [grain, setGrain] = useState(1);
  useLayoutEffect(() => {
    const { current } = ref;
    if (!current) return;
    const measure = () => {
      setWidth(Math.round(current.getBoundingClientRect().width) || fallback);
      setGrain(window.devicePixelRatio >= 1.5 ? 0.5 : 1);
    };
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(measure);
    observer.observe(current);
    return () => observer.disconnect();
  }, [fallback]);
  return { ref, width, grain };
}

const average = (logs: readonly InsightLog[]) => {
  const known = logs.flatMap(({ latencyMs }) => latencyMs ?? []);
  return known.length > 0 ? known.reduce((sum, value) => sum + value, 0) / known.length : null;
};
const costOf = (logs: readonly InsightLog[]) => logs.reduce((sum, log) => sum + (log.estimatedCost ?? 0), 0);

/** 没有成功的各是什么原因，多的在前。客户端自己断开的不算。 */
function reasonsOf(logs: readonly InsightLog[]) {
  const counts = new Map<string, number>();
  for (const log of logs) {
    const failure = logLamp(log) === 'off' ? null : failureOf(log);
    if (failure) counts.set(failure.short, (counts.get(failure.short) ?? 0) + 1);
  }
  return [...counts].sort((a, b) => b[1] - a[1]);
}

/** 同一天的只写时间。 */
const clock = (at: string | null, now: string | null) =>
  formatDateTimeMinuteLocal(at).slice(0, 10) === formatDateTimeMinuteLocal(now).slice(0, 10)
    ? formatTimeLocal(at)
    : formatDateTimeMinuteLocal(at);

function Readout({ value, label, title, children }: { value: string; label: string; title: ReactNode; children: ReactNode }) {
  return (
    <div className="grid min-w-0 grid-cols-[auto_minmax(0,1fr)] items-end gap-x-5 gap-y-2 max-sm:gap-x-4">
      <span className="text-[3.5rem] leading-[0.82] max-sm:text-[2.75rem]"><BigNumber text={value} /></span>
      <p className="flex h-7 min-w-0 items-center gap-2 text-lg font-semibold tracking-[-0.01em] max-sm:text-base">{title}</p>
      <p className="cb-muted h-5 text-control">{label}</p>
      <p className="cb-muted flex min-h-5 min-w-0 flex-wrap gap-x-3.5 text-control tabular-nums">{children}</p>
    </div>
  );
}

const ThreadMark = memo(function ThreadMark({ thread, path, plugs, thick, age, dim, delay, fresh }: {
  thread: Thread;
  path: string;
  plugs: string;
  thick: number;
  /** 越新越亮。 */
  age: number;
  dim: boolean;
  delay: number;
  /** 打开页面以后才来的，接通时有一道光走过去。 */
  fresh: boolean;
}) {
  // 每根线只在出现时画一次，之后的刷新不再重播。
  const [entrance] = useState({ delay, fresh });
  return (
    <g
      data-state={thread.lamp}
      data-dim={dim || undefined}
      className="cb-thread"
      style={{ '--age': age, '--delay': `${entrance.delay}ms` } as CSSProperties}
    >
      <path d={path} pathLength={1} style={{ d: `path("${path}")` } as CSSProperties} className="cb-thread-line" />
      <path d={plugs} strokeWidth={thick} style={{ d: `path("${plugs}")` } as CSSProperties} className="cb-thread-plug" />
      {thread.at[3] === null && (
        <circle className="cb-thread-loose" r={2.5} style={{ transform: `translate(${path.split(' ').slice(-2).map((value) => `${value}px`).join(',')})` }} />
      )}
      {entrance.fresh && <path d={path} pathLength={1} className="cb-thread-run" />}
    </g>
  );
});

/** 每次请求在插座上占的一格。它们叠起来是一条，长短是次数，颜色是结果。 */
function plugsOf({ at: [y0, , , y3] }: Thread, { x: [x0, , , x3] }: Columns, { pitch, inset }: Board): string {
  const middle = pitch / 2 - inset;
  return `M${x0 - PLUG - 2} ${y0 + middle}h${PLUG}${y3 === null ? '' : `M${x3 + 2} ${y3 + middle}h${PLUG}`}`;
}

interface Props {
  scope: DashboardChannelScope;
  accounts: readonly ManagementAccount[];
  /** 密钥还没有读到时为空。 */
  keys: readonly ManagementDownstreamKey[] | null;
  power: ConnectionSwitches;
  probes: Probes;
  /** 坐在面板上沿的 π。 */
  operator: { state: PiState; greeting: string };
}

/** 总机：最近的每次请求是一根线，从密钥经过模型接到连接。哪里断了，一眼就能看到。 */
export function Switchboard({ operator, recent: { calls, error, reload }, ...props }: Props & {
  recent: ReturnType<typeof useRecentCalls>;
}) {
  return (
    <section aria-label="总机" className="cb-ocean cb-ink relative min-h-[33rem] p-7 max-sm:p-4">
      <Operator {...operator} beat={calls?.logs[0]?.id} className="right-9 max-sm:-right-1 max-sm:scale-[.66]" />
      {calls?.logs.length === 0 ? (
        <p className="cb-muted grid min-h-[29.5rem] place-content-center text-sm">还没有请求</p>
      ) : calls ? (
        <Loom key={calls.scope} logs={calls.logs} {...props} />
      ) : error ? (
        <div className="grid min-h-[30rem] place-content-center justify-items-center gap-4">
          <p role="alert" className="cb-muted text-sm"><ErrorText error={error} expandable /></p>
          <Button variant="secondary" size="sm" onClick={() => void reload()}>重试</Button>
        </div>
      ) : (
        <p role="status" className="sr-only">正在读取…</p>
      )}
    </section>
  );
}

function Loom({ scope, logs, accounts, keys, power, probes }: Omit<Props, 'operator'> & { logs: readonly InsightLog[] }) {
  const navigate = useNavigate();
  const { ref, width, grain } = useCanvas(1000);
  const { columns, size, narrow } = useMemo(() => layoutFor(width, grain), [width, grain]);
  const calls = useMemo(() => logs.map(toCall), [logs]);
  const settled = useRef<{ board: Board; newest: number } | null>(null);
  const board = useMemo(() => arrange(calls, size, settled.current?.board), [calls, size]);
  const before = settled.current;
  useEffect(() => {
    settled.current = { board, newest: logs[0]?.id ?? 0 };
  }, [board, logs]);

  const [hover, setHover] = useState<Focus | null>(null);
  const [opened, setOpened] = useState<{ side: Side; id: string } | null>(null);
  const look = useCallback((next: Focus | null) => setHover((current) => (sameFocus(current, next) ? current : next)), []);
  const focus: Focus | null = hover ?? (opened && { kind: 'socket', ...opened });

  const byId = useMemo(() => new Map(logs.map((log) => [log.id, log])), [logs]);
  const callById = useMemo(() => new Map(calls.map((call) => [call.id, call])), [calls]);
  /** 亮着的是哪些请求，没有在看哪一部分时为空，全部亮着。 */
  const lit = useMemo(() => {
    if (!focus) return null;
    if (focus.kind === 'call') return new Set([focus.id]);
    if (focus.kind === 'outcome') return new Set(calls.filter((call) => call.lamp === focus.lamp).map((call) => call.id));
    return new Set(board.sockets[focus.side].find((socket) => socket.id === focus.id)?.calls);
  }, [focus, calls, board]);

  const nameOf = (side: Side, id: string): Name => {
    if (id === REST) return { text: '其余', translate: true };
    if (side === 'model') return id === UNKNOWN ? { text: '未知模型', translate: true } : { text: id };
    if (side === 'key') {
      if (id === GLOBAL) return { text: '全局访问令牌', translate: true };
      const key = keys?.find((item) => String(item.id) === id);
      if (key) return { text: key.name };
      return keys ? { text: deletedKeyLabel(Number(id)), translate: true } : { text: `#${id}` };
    }
    const account = accounts.find((item) => String(item.id) === id);
    const log = logs.find((item) => String(item.accountId ?? UNKNOWN) === id);
    const { label, translate } = account
      ? resolveConnectionLabel(account)
      : resolveLogConnectionLabel({ accountId: Number(id) || null, username: log?.username ?? null }, accounts);
    return { text: label, translate };
  };

  const total = logs.length;
  const oldestFirst = useMemo(() => [...board.threads].sort((a, b) => a.id - b.id), [board]);
  // 出问题的画在上面，不会被别的线盖住。
  const painted = useMemo(() => {
    const rank = { off: 0, on: 1, warn: 2, error: 3 } satisfies Record<LampState, number>;
    return oldestFirst
      .map((thread, age) => ({ thread, age, path: threadPath(thread, columns), plugs: plugsOf(thread, columns, board) }))
      .sort((a, b) => rank[a.thread.lamp] - rank[b.thread.lamp] || a.age - b.age);
  }, [oldestFirst, columns, board]);

  const lamps = useMemo(() => {
    const shown = narrow ? logs.slice(0, 48) : logs;
    return [...shown].reverse().map((log) => ({
      id: String(log.id),
      name: log.modelRequested || log.modelActual || '未知模型',
      state: logLamp(log),
      status: `${failureOf(log)?.short ?? '成功'}，${formatDurationMs(log.latencyMs)}`,
      level: latencyLevel(log.latencyMs),
      log,
    }));
  }, [logs, narrow]);
  const strip = useMemo(
    () => (lit ? lamps.map((lamp) => (lit.has(lamp.log.id) ? lamp : { ...lamp, state: 'off' as const })) : lamps),
    [lamps, lit],
  );

  const openLog = (id: number) => navigate(`/logs?detail=${id}`);
  const pointAt = (event: PointerEvent<HTMLDivElement>) => {
    if (!event.currentTarget.contains(event.target as Node)) return null;
    if ((event.target as Element).closest('button')) return null;
    const box = event.currentTarget.getBoundingClientRect();
    // 点开了一个插座时，只在它的线里找。
    const within = opened && lit ? board.threads.filter((thread) => lit.has(thread.id) || hover?.kind === 'call') : board.threads;
    return nearest(within, columns, { x: event.clientX - box.left, y: event.clientY - box.top }, 14);
  };

  const single = focus?.kind === 'call' ? board.threads.find((thread) => thread.id === focus.id) : undefined;
  const newest = logs[0]!;
  const oldest = logs.at(-1)!;

  return (
    <>
      <header className="flex min-h-20 flex-wrap items-start justify-between gap-x-8 gap-y-4">
        <Reading focus={focus} logs={logs} lit={lit} byId={byId} callById={callById} nameOf={nameOf} />
        <div className="flex flex-wrap gap-1.5 sm:pt-1.5">
          {OUTCOMES.map(({ lamp, label, view }) => {
            const count = calls.filter((call) => call.lamp === lamp).length;
            if (count === 0) return null;
            const isActive = focus?.kind === 'outcome' && focus.lamp === lamp;
            return (
              <Link
                key={lamp}
                to={logsPath({ status: view, access: scope })}
                onPointerEnter={(event) => event.pointerType !== 'touch' && look({ kind: 'outcome', lamp })}
                onPointerLeave={() => look(null)}
                onFocus={() => look({ kind: 'outcome', lamp })}
                onBlur={() => look(null)}
                className={cn(
                  'flex h-8 items-center gap-2 rounded-full px-3 text-control outline-none transition-[background-color,opacity] duration-150 focus-visible:ring-2 focus-visible:ring-ring',
                  isActive ? 'bg-[var(--cb-line-2)]' : 'bg-[var(--cb-well)]',
                  focus && !isActive && 'opacity-60',
                )}
              >
                <span data-state={lamp} aria-hidden="true" className="cb-lamp size-1.5 rounded-full" />
                <span>{label}</span>
                <span className="font-semibold tabular-nums">{count}</span>
              </Link>
            );
          })}
        </div>
      </header>

      <div className="cb-faint relative mt-7 mb-3 h-5 text-xs max-sm:mt-5">
        {SIDES.map((side) => {
          const [, x1, x2, x3] = columns.x;
          const place = { key: { left: 0 }, model: { left: x1, width: x2 - x1 }, connection: { left: x3 } }[side];
          return (
            <Link
              key={side}
              to={COLUMNS[side].to}
              style={place}
              className={cn(
                'absolute top-0 rounded-sm underline-offset-4 outline-none hover:text-[var(--cb-text)] hover:underline focus-visible:ring-2 focus-visible:ring-ring',
                side === 'model' && 'text-center',
                side === 'connection' && 'pl-4 max-sm:pl-3',
              )}
            >
              {COLUMNS[side].label}
            </Link>
          );
        })}
      </div>

      <div
        ref={ref}
        data-active={single ? true : undefined}
        onPointerMove={(event) => {
          if (event.pointerType === 'touch') return;
          const thread = pointAt(event);
          if (thread) look({ kind: 'call', id: thread.id });
          else if (!(event.target as Element).closest('button')) look(null);
        }}
        onPointerLeave={() => look(null)}
        onClick={(event) => {
          const thread = pointAt(event as unknown as PointerEvent<HTMLDivElement>);
          if (!thread) return;
          // 触屏没有悬停：第一次点只看是哪一条，再点才打开。
          if (focus?.kind === 'call' && focus.id === thread.id) openLog(thread.id);
          else look({ kind: 'call', id: thread.id });
        }}
        style={{ height: board.height }}
        className="relative transition-[height] duration-500 ease-out data-active:cursor-pointer"
      >
        <svg aria-hidden="true" className="pointer-events-none absolute inset-0 size-full overflow-visible">
          {painted.map(({ thread, age, path, plugs }) => {
            const late = before ? oldestFirst.filter((other) => other.id > before.newest && other.id < thread.id).length : age;
            return (
              <ThreadMark
                key={thread.id}
                thread={thread}
                path={path}
                plugs={plugs}
                thick={board.pitch}
                age={0.24 + 0.66 * ((age + 1) / total) ** 1.6}
                dim={lit !== null && !lit.has(thread.id)}
                delay={before ? Math.min(late * 160, 1600) : 200 + age * 9}
                fresh={before !== null}
              />
            );
          })}
          {single && <path data-state={single.lamp} d={threadPath(single, columns)} className="cb-thread cb-thread-single" />}
        </svg>
        {SIDES.flatMap((side) =>
          board.sockets[side].map((socket) => (
            <SocketButton
              key={`${side} ${socket.id}`}
              socket={socket}
              columns={columns}
              narrow={narrow}
              name={nameOf(side, socket.id)}
              account={side === 'connection' ? accounts.find((account) => String(account.id) === socket.id) : undefined}
              count={lit ? socket.calls.filter((id) => lit.has(id)).length : socket.calls.length}
              dim={lit !== null && !socket.calls.some((id) => lit.has(id))}
              isOpen={opened?.side === side && opened.id === socket.id}
              onOpenChange={(open) => setOpened(open ? { side, id: socket.id } : null)}
              onLook={(on) => look(on ? { kind: 'socket', side, id: socket.id } : null)}
            >
              <SocketCard
                side={side}
                id={socket.id}
                name={nameOf(side, socket.id)}
                logs={socket.calls.flatMap((id) => byId.get(id) ?? [])}
                merged={socket.merged.map((item) => ({ ...item, name: nameOf(side, item.id) }))}
                accounts={accounts}
                keys={keys}
                power={power}
                probes={probes}
              />
            </SocketButton>
          )),
        )}
      </div>

      <div className="mt-7 max-sm:mt-5">
        <LampBoard
          wave
          label="最近每次请求的耗时和结果"
          items={strip}
          onActive={(lamp) => look(lamp && { kind: 'call', id: lamp.log.id })}
          onOpen={(lamp) => openLog(lamp.log.id)}
          className="h-11"
        />
        <p className="cb-faint mt-2 flex justify-between text-xs tabular-nums" translate="no">
          <span>{clock((narrow ? logs[lamps.length - 1] ?? oldest : oldest).createdAt, newest.createdAt)}</span>
          <span>{clock(newest.createdAt, newest.createdAt)}</span>
        </p>
      </div>
    </>
  );
}

function Reading({ focus, logs, lit, byId, callById, nameOf }: {
  focus: Focus | null;
  logs: readonly InsightLog[];
  lit: ReadonlySet<number> | null;
  byId: ReadonlyMap<number, InsightLog>;
  callById: ReadonlyMap<number, Call>;
  nameOf: (side: Side, id: string) => Name;
}) {
  const log = focus?.kind === 'call' ? byId.get(focus.id) : undefined;
  const call = log && callById.get(log.id);
  if (log && call) {
    const failure = failureOf(log);
    const { key, model, connection } = call.plugs;
    return (
      <Readout
        value={formatDurationMs(log.latencyMs)}
        label="耗时"
        title={
          <>
            <BrandAvatar model={model} size={20} onInk />
            <Named name={nameOf('model', model)} className="truncate" />
          </>
        }
      >
        <span>{formatTimeLocal(log.createdAt)}</span>
        <Named name={nameOf('key', key)} />
        {connection !== null && <Named name={nameOf('connection', connection)} />}
        {failure ? <Reason lamp={call.lamp} text={failure.short} /> : (log.estimatedCost ?? 0) > 0 && <span>{formatCompactUsd(log.estimatedCost)}</span>}
      </Readout>
    );
  }
  const shown = lit ? logs.filter((item) => lit.has(item.id)) : logs;
  const succeeded = shown.filter((item) => item.status === 'success').length;
  const time = average(shown);
  const cost = costOf(shown);
  const facts = (
    <>
      {time !== null && <span>{`平均 ${formatDurationMs(time)}`}</span>}
      {cost > 0 && <span>{formatCompactUsd(cost)}</span>}
    </>
  );
  const reasons = reasonsOf(shown).slice(0, 2);
  if (focus?.kind === 'outcome') {
    const outcome = OUTCOMES.find(({ lamp }) => lamp === focus.lamp)!;
    return (
      <Readout value={`${formatInteger(shown.length)}`} label="次请求" title={outcome.label}>
        {reasons.length > 0 && focus.lamp !== 'on'
          ? reasons.map(([reason, count]) => <Reason key={reason} lamp={focus.lamp} text={reason} count={count} />)
          : facts}
      </Readout>
    );
  }
  const rate = `${Math.floor((succeeded / Math.max(1, shown.length)) * 100)}%`;
  if (focus?.kind === 'socket')
    return (
      <Readout
        value={rate}
        label="成功率"
        title={
          <>
            {focus.side === 'model' && focus.id !== REST && <BrandAvatar model={focus.id} size={20} onInk />}
            <Named name={nameOf(focus.side, focus.id)} className="truncate" />
          </>
        }
      >
        <span>{`${formatInteger(shown.length)} 次请求`}</span>
        {facts}
        {reasons[0] && <Reason lamp="error" text={reasons[0][0]} count={reasons[0][1]} />}
      </Readout>
    );
  return (
    <Readout value={rate} label="成功率" title={`最近 ${formatInteger(shown.length)} 次请求`}>
      {facts}
    </Readout>
  );
}

function Reason({ lamp, text, count }: { lamp: LampState; text: string; count?: number }) {
  return (
    <span className={cn('whitespace-nowrap', lamp === 'error' && 'text-[var(--lamp-error)]', lamp === 'warn' && 'text-[var(--lamp-warn)]')}>
      <span>{text}</span>
      {count !== undefined && <span className="ml-1.5 font-semibold">{count}</span>}
    </span>
  );
}

function SocketButton({ socket, columns, narrow, name, account, count, dim, isOpen, onOpenChange, onLook, children }: {
  socket: Socket;
  columns: Columns;
  narrow: boolean;
  name: Name;
  account?: ManagementAccount;
  count: number;
  dim: boolean;
  isOpen: boolean;
  onOpenChange: (open: boolean) => void;
  onLook: (on: boolean) => void;
  children: ReactNode;
}) {
  const { side, id, top, height } = socket;
  const [x0, x1, x2, x3] = columns.x;
  const place = {
    key: { left: 0, width: x0 },
    model: { left: x1, width: x2 - x1 },
    connection: { left: x3, right: 0 },
  }[side];
  const lamp = account && connectionLamp(account);
  const troubled = lamp === 'warn' || lamp === 'error';
  const icon = side === 'model' && (id === REST
    ? <Ellipsis className="cb-faint size-4.5 shrink-0" aria-hidden="true" />
    : <BrandAvatar model={id} size={18} onInk />);
  const number = (
    <span aria-hidden="true" className={cn('shrink-0 text-xs tabular-nums', dim || count === 0 ? 'cb-faint' : 'cb-muted')}>
      {count > 0 ? formatInteger(count) : ''}
    </span>
  );
  return (
    <Popover open={isOpen} onOpenChange={onOpenChange}>
      <PopoverTrigger asChild>
        <button
          type="button"
          aria-label={`${name.text}，${socket.calls.length} 次请求`}
          onPointerEnter={(event) => event.pointerType !== 'touch' && onLook(true)}
          onPointerLeave={(event) => event.pointerType !== 'touch' && onLook(false)}
          onFocus={() => onLook(true)}
          onBlur={() => onLook(false)}
          style={{ ...place, height, transform: `translateY(${top}px)` }}
          className={cn(
            'cb-switch absolute top-0 flex cursor-pointer items-center gap-2 text-left text-control font-semibold outline-none focus-visible:ring-2 focus-visible:ring-ring',
            side === 'key' && 'rounded-md pr-3.5',
            side === 'connection' && 'rounded-md pl-4 max-sm:pl-3',
            side === 'model' && 'cb-switch-model rounded-lg px-3 max-sm:justify-center max-sm:px-0',
          )}
          data-dim={dim || undefined}
        >
          {icon}
          {!(narrow && side === 'model') && (
            <>
              <Named name={name} className={cn('min-w-0 flex-1 truncate', lamp === 'off' && 'cb-faint')} />
              {troubled && <span data-state={lamp} aria-hidden="true" className="cb-lamp size-1.5 shrink-0 rounded-full" />}
              {!narrow && number}
            </>
          )}
        </button>
      </PopoverTrigger>
      <PopoverContent
        // 挂在插座下面，不挡住它的线。
        side="bottom"
        align={{ key: 'start' as const, model: 'center' as const, connection: 'end' as const }[side]}
        sideOffset={6}
        className="w-72 max-w-[calc(100vw-2rem)]"
      >
        {children}
      </PopoverContent>
    </Popover>
  );
}
