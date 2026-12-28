import { memo, useRef, useState, type CSSProperties, type KeyboardEvent, type MouseEvent, type PointerEvent, type ReactNode } from 'react';
import { cn } from '@/lib/utils';

/** 亮=可用，琥珀=变慢或冷却，红=失败，暗=停用。 */
export type LampState = 'on' | 'warn' | 'error' | 'off';

export interface LampItem {
  id: string;
  name: string;
  state: LampState;
  /** 状态的文字，供读屏和悬停使用。 */
  status: string;
  /** 灯柱高度，0 到 1。 */
  level: number;
  /** 正在等新的结果，灯轻轻呼吸，有结果时重新亮起。 */
  waiting?: boolean;
}

interface LampFieldProps<T extends LampItem> {
  items: readonly T[];
  label: string;
  /** 指针或焦点停在哪盏灯上，离开时为 null。 */
  onActive: (item: T | null) => void;
  onOpen: (item: T) => void;
  className?: string;
}

/**
 * 一片灯只占一个 Tab 位置，用方向键在灯之间移动。
 * rowSize 返回一行有几盏灯，用来算上下键跳到哪一盏；只有一行时不传。
 */
export function useLampCursor<T extends LampItem>(
  { items, onActive, onOpen }: Pick<LampFieldProps<T>, 'items' | 'onActive' | 'onOpen'>,
  rowSize?: (buttons: NodeListOf<HTMLElement>) => number,
  /** 触屏没有悬停：第一次点只换读数，再点同一盏才打开。 */
  peek = true,
  /** 按 Tab 进来先停在第几盏。 */
  start = 0,
) {
  const [cursor, setCursor] = useState(start);
  const touched = useRef(false);
  const peeked = useRef<string | null>(null);
  const field = useRef<HTMLDivElement>(null);
  const last = items.length - 1;
  const current = Math.min(cursor, last);
  const move = (event: KeyboardEvent) => {
    const buttons = field.current?.querySelectorAll<HTMLElement>('button');
    if (!buttons) return;
    const row = rowSize?.(buttons) ?? 0;
    const next = {
      ArrowRight: current + 1,
      ArrowLeft: current - 1,
      ArrowDown: row && current + row,
      ArrowUp: row && current - row,
      Home: 0,
      End: last,
    }[event.key];
    if (next === undefined || (row === 0 && /Up|Down/.test(event.key))) return;
    event.preventDefault();
    buttons[Math.max(0, Math.min(last, next))]?.focus();
  };
  return {
    field: {
      ref: field,
      role: 'group',
      onKeyDown: move,
      onPointerLeave: (event: PointerEvent) => {
        if (event.pointerType !== 'touch') onActive(null);
      },
    },
    lamp: (item: T, index: number) => ({
      type: 'button' as const,
      tabIndex: index === current ? 0 : -1,
      'aria-label': `${item.name}，${item.status}`,
      onPointerEnter: (event: PointerEvent) => {
        if (event.pointerType !== 'touch') onActive(item);
      },
      onFocus: () => {
        setCursor(index);
        onActive(item);
      },
      onBlur: () => {
        peeked.current = null;
        onActive(null);
      },
      onPointerDown: (event: PointerEvent) => {
        touched.current = event.pointerType === 'touch';
      },
      onClick: (event: MouseEvent<HTMLElement>) => {
        // detail 为 0 是键盘或读屏触发的，直接打开。
        if (peek && touched.current && event.detail !== 0 && peeked.current !== item.id) {
          event.currentTarget.focus();
          peeked.current = item.id;
          onActive(item);
        } else onOpen(item);
      },
    }),
  };
}

/** 墨色总览：左侧是读数，右侧是灯，面板窄时上下叠放。指到哪盏灯，读数就换成哪一条。 */
export function LampPanel({
  label,
  title,
  value,
  note,
  children,
  className,
}: {
  label: string;
  title: ReactNode;
  value: ReactNode;
  note?: ReactNode;
  children: ReactNode;
  /** 用 @2xl/panel 断点设置左右排开时的高度。 */
  className?: string;
}) {
  return (
    <section aria-label={label} className="cb-ocean cb-ink @container/panel">
      <div
        className={cn(
          'grid gap-6 p-6 @2xl/panel:grid-cols-[minmax(13rem,17rem)_minmax(0,1fr)] @2xl/panel:gap-10',
          className,
        )}
      >
        <div className="flex min-w-0 flex-col justify-between gap-3">
          <p className="cb-muted flex min-w-0 items-center gap-2 text-control font-semibold">{title}</p>
          <div>
            <p className="truncate text-[2.125rem] leading-none font-semibold tracking-[-0.035em] tabular-nums">
              {value}
            </p>
            <p className="cb-faint mt-2.5 min-h-4 truncate text-xs">{note}</p>
          </div>
        </div>
        {children}
      </div>
    </section>
  );
}

/** 读数里的状态：一盏小灯加文字。 */
export function LampStatus({ state, children }: { state: LampState; children: ReactNode }) {
  return (
    <>
      <span data-state={state} className="cb-lamp mr-2 inline-block size-1.5 rounded-full align-middle" />
      {children}
    </>
  );
}

/** 列表行左侧的一盏灯，放在图标的位置上。等结果时不知道好坏，用中性的颜色呼吸。 */
export function LineLamp({ state, waiting }: { state: LampState; waiting?: boolean }) {
  return (
    <span
      data-state={waiting ? undefined : state}
      aria-hidden="true"
      className={cn('cb-lamp h-4 w-1.5 shrink-0 rounded-full', waiting && 'cb-lamp-wait')}
    />
  );
}

/** 灯只有颜色，错误和警告另外念给读屏，接在名称后面。 */
export function LampNote({ state }: { state: LampState }) {
  if (state !== 'error' && state !== 'warn') return null;
  return <span className="sr-only">{state === 'error' ? '，错误' : '，警告'}</span>;
}

/** 等待结果：三盏灯依次闪。 */
export function Waiting({ label }: { label: string }) {
  return (
    <span role="status" className="flex h-6 items-center gap-1.5">
      <span className="sr-only">{label}</span>
      {[0, 1, 2].map((index) => (
        <span
          key={index}
          aria-hidden="true"
          style={{ '--i': index } as CSSProperties}
          className="cb-lamp cb-lamp-wait h-4 w-1.5 rounded-full"
        />
      ))}
    </span>
  );
}

/** 墨色面板上的灯柱：一根对应一条记录，高度表示数量，颜色表示状态。 */
export function LampBoard<T extends LampItem>({
  items,
  label,
  onActive,
  onOpen,
  foot,
  selected,
  lit,
  wave = false,
  className,
}: LampFieldProps<T> & {
  /** 灯柱下方的图标。有图标时灯柱加宽，放不下时横向滚动。 */
  foot?: (item: T) => ReactNode;
  /** 灯柱用作筛选时当前选中的一根，没有选中时为 null。 */
  selected?: string | null;
  /** 没有指着哪一根时，读数说的是这一根，只有它是亮的。不传时读数说的是全部，每一根都亮。 */
  lit?: string;
  /** 细灯柱以中线对齐，像一段波形，用来表示先后发生的记录。 */
  wave?: boolean;
}) {
  const { field, lamp } = useLampCursor(
    { items, onActive, onOpen },
    undefined,
    selected === undefined,
    lit === undefined ? 0 : Math.max(0, items.findIndex(({ id }) => id === lit)),
  );
  return (
    <div
      {...field}
      aria-label={label}
      className={cn(
        'group/board flex min-w-0 items-stretch justify-end-safe',
        // 外扩一圈再用内边距补回来，滚动时光晕和焦点框不会被切掉。
        foot && '-mx-6 -my-4 overflow-x-auto px-6 py-4 [mask-image:linear-gradient(to_right,transparent,#000_1.5rem,#000_calc(100%-1.5rem),transparent)] [scrollbar-width:none]',
        className,
      )}
    >
      {items.map((item, index) => (
        <button
          key={item.id}
          {...lamp(item, index)}
          aria-pressed={selected === undefined ? undefined : item.id === selected}
          className={cn(
            'group/lamp flex min-w-0 flex-1 cursor-pointer justify-center rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring',
            foot ? 'max-w-12 min-w-9 flex-col items-center gap-3' : ['items-end', items.length < 30 ? 'max-w-10' : 'max-w-5'],
            selected && item.id !== selected && 'opacity-35',
          )}
        >
          <span className={cn('flex min-h-0 w-full flex-1 justify-center self-stretch', wave ? 'items-center' : 'items-end')}>
            <span
              data-state={item.waiting ? undefined : item.state}
              style={{
                height: `${10 + Math.max(0, Math.min(1, item.level)) * 90}%`,
                // 等待时每 8 盏重复一次，像一道光从左往右走。
                '--i': item.waiting ? index % 8 : index,
              } as CSSProperties}
              className={cn(
                'cb-lamp block w-[68%] rounded-full [transition:opacity_0.15s,height_0.5s_cubic-bezier(0.16,1,0.3,1)] group-hover/lamp:opacity-100! group-focus-visible/lamp:opacity-100!',
                lit === undefined
                  ? 'group-hover/board:opacity-40'
                  : item.id === lit
                    ? 'group-hover/board:opacity-30 group-has-focus-visible/board:opacity-30'
                    : 'opacity-30',
                item.waiting ? 'cb-lamp-wait' : 'cb-lamp-rise',
                wave ? 'cb-lamp-wave max-w-1.5' : 'max-w-2.5',
              )}
            />
          </span>
          {foot?.(item)}
        </button>
      ))}
    </div>
  );
}

/** 第一行有几盏灯。 */
function firstRow(buttons: NodeListOf<HTMLElement>): number {
  const top = buttons[0]?.offsetTop;
  let count = 0;
  while (count < buttons.length && buttons[count]?.offsetTop === top) count += 1;
  return count;
}

/** 几十到上千条记录的灯阵：一盏小灯对应一条记录，亮度表示数量，颜色表示状态。 */
export const LampMatrix = memo(function LampMatrix<T extends LampItem>({
  items,
  label,
  onActive,
  onOpen,
  className,
}: LampFieldProps<T>) {
  const { field, lamp } = useLampCursor({ items, onActive, onOpen }, firstRow);
  // 数量多时灯变小，整块面板的高度才不会撑开。
  const cell = items.length > 600 ? 'h-3 w-2' : items.length > 160 ? 'h-4 w-2.5' : 'h-6 w-4';
  return (
    <div
      {...field}
      aria-label={label}
      className={cn('cb-lamp-sweep flex min-w-0 flex-wrap content-center', className)}
    >
      {items.map((item, index) => (
        <button
          key={item.id}
          {...lamp(item, index)}
          className={cn(
            'group/lamp grid cursor-pointer place-items-center rounded-[4px] outline-none focus-visible:ring-2 focus-visible:ring-ring',
            cell,
          )}
        >
          <span
            data-state={item.state}
            style={{ '--level': 0.45 + Math.max(0, Math.min(1, item.level)) * 0.55 } as CSSProperties}
            className="cb-lamp cb-lamp-dot block h-[68%] w-[42%] rounded-full transition-transform duration-150 group-hover/lamp:scale-150 group-focus-visible/lamp:scale-150"
          />
        </button>
      ))}
    </div>
  );
}) as <T extends LampItem>(props: LampFieldProps<T>) => ReactNode;

/** 一排刻度，亮起的部分是比例。 */
export function LampMeter({
  value,
  label,
  ticks = 40,
  alert = true,
  className,
}: {
  /** 0 到 1，超过 1 按 1 显示。 */
  value: number;
  /** 读屏名称。 */
  label: string;
  ticks?: number;
  /** 比例表示用掉了多少时，快满变琥珀、用完变红。 */
  alert?: boolean;
  className?: string;
}) {
  const share = Math.max(0, Math.min(1, value));
  // 只要用过就至少亮一格，没用完就至少留一格。
  const lit = share === 0 ? 0 : share === 1 ? ticks : Math.min(ticks - 1, Math.max(1, Math.round(share * ticks)));
  return (
    <span
      role="meter"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={Math.round(share * 100)}
      className={cn('flex h-4 items-stretch justify-between', className)}
    >
      {Array.from({ length: ticks }, (_, index) => (
        <span
          key={index}
          data-state={index >= lit ? 'off' : alert && share === 1 ? 'error' : alert && share >= 0.9 ? 'warn' : 'on'}
          className="cb-lamp w-[3px] rounded-full"
        />
      ))}
    </span>
  );
}

/** 纸面上的一排小灯，只作概览；每盏灯的名称和状态放在 title 里。 */
export function LampRow({
  items,
  max = 24,
  className,
}: {
  items: Pick<LampItem, 'id' | 'name' | 'state' | 'status'>[];
  max?: number;
  className?: string;
}) {
  const shown = items.slice(0, max);
  return (
    <span className={cn('inline-flex min-w-0 flex-wrap items-center gap-1', className)}>
      {shown.map((item) => (
        <span
          key={item.id}
          data-state={item.state}
          title={`${item.name}，${item.status}`}
          className="cb-lamp h-3.5 w-1.5 shrink-0 rounded-full"
        />
      ))}
      {items.length > max && (
        <span className="cb-faint ml-0.5 text-xs tabular-nums">+{items.length - max}</span>
      )}
    </span>
  );
}
