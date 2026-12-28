import { Fragment, useEffect, useRef, useState, type CSSProperties, type KeyboardEvent, type PointerEvent } from 'react';
import type { LampState } from '@/components/shared/Lamps';
import { cn } from '@/lib/utils';
import { percentOf } from './routePresentation';

interface MixPart {
  id: string;
  name: string;
  /** 分到百分之几，用不上的是 0。 */
  share: number;
  /** 写出来的百分比，见 wholePercents。 */
  percent: number;
  state: LampState;
}

/** 按新的比例改权重，返回有没有改动；不传就恢复原样。 */
export type Adjust = (target?: ReadonlyMap<string, number>) => boolean;

/** 每边至少留 1%，已经不足 1% 的一边以当前份额为下限。 */
const LEAST = 1;

function bounds(left: MixPart, right: MixPart) {
  const both = left.share + right.share;
  const minLeft = Math.min(LEAST, left.share, both / 2);
  const maxLeft = both - Math.min(LEAST, right.share, both / 2);
  return { both, minLeft, maxLeft };
}

/** 占得越多越深，和下面那一行的灯是同一个深浅。 */
export const levelOf = (share: number, most: number) => 0.6 + 0.4 * (most > 0 ? share / most : 1);

/**
 * 一档里的几条通道怎么分请求，是列表里那根线放大的样子：正在使用的一档是亮的，备用的一档只有底色。
 * 两段之间的分界线可以左右拖，拖的时候跟着指针走，松开后落到最接近的整数权重上。
 */
export function TierSplit({
  parts,
  lit,
  known = true,
  grab,
  active,
  onActive,
  onOpen,
}: {
  parts: readonly MixPart[];
  /** 现在用的就是这一档。 */
  lit: boolean;
  /** 比例还没有算出来时只画段，不写数字。 */
  known?: boolean;
  /** 开始改比例时调用，记下现在的权重。不能改时不传。 */
  grab?: () => Adjust;
  /** 指着哪一条，其余的退后。 */
  active: string | null;
  onActive: (id: string | null) => void;
  onOpen: (id: string) => void;
}) {
  const bar = useRef<HTMLDivElement>(null);
  /** 正在拖的那条分界线，和拖到的比例。 */
  const [held, setHeld] = useState<{ id: string; shares: ReadonlyMap<string, number> } | null>(null);
  const release = useRef<(() => void) | null>(null);
  useEffect(() => () => release.current?.(), []);

  const shareOf = (part: MixPart) => held?.shares.get(part.id) ?? part.share;
  const visible = parts.filter(({ share }) => share > 0);
  const most = Math.max(...visible.map(({ share }) => share));
  const gap = !grab ? 4 : visible.length <= 6 ? 10 : visible.length <= 12 ? 6 : 3;
  let at = 0;
  let index = 0;
  const placed = parts.map((part) => {
    const share = part.share > 0 ? shareOf(part) / 100 : 0;
    const place = { part, share, at, index: Math.min(index, visible.length - 1) };
    if (part.share > 0) {
      at += share;
      index += 1;
    }
    return place;
  });

  /** 两段一起变，左边多多少右边就少多少，两边都留一点。 */
  const between = (left: MixPart, right: MixPart, delta: number) => {
    const { both, minLeft, maxLeft } = bounds(left, right);
    const next = Math.min(maxLeft, Math.max(minLeft, left.share + delta));
    return new Map([
      [left.id, next],
      [right.id, both - next],
    ]);
  };

  const drag = (event: PointerEvent<HTMLSpanElement>, left: MixPart, right: MixPart) => {
    if (event.button !== 0 || !grab || !bar.current) return;
    release.current?.();
    const adjust = grab();
    const { pointerId, clientX } = event;
    const width = bar.current.clientWidth - gap * (visible.length - 1);
    const move = (moved: globalThis.PointerEvent) => {
      if (moved.pointerId !== pointerId) return;
      const delta = ((moved.clientX - clientX) / width) * 100;
      const target = between(left, right, delta);
      setHeld({ id: left.id, shares: target });
      // 回到原来的位置，权重也回到原来的。
      if (Math.abs(delta) < 0.5) adjust();
      else adjust(target);
    };
    const end = (ended: globalThis.PointerEvent) => {
      if (ended.pointerId !== pointerId) return;
      if (ended.type === 'pointercancel') adjust();
      stop();
    };
    // 只取消这一次拖动，不让外层的面板也收到。
    const escape = (pressed: globalThis.KeyboardEvent) => {
      if (pressed.key !== 'Escape') return;
      pressed.preventDefault();
      pressed.stopPropagation();
      adjust();
      stop();
    };
    const stop = () => {
      release.current = null;
      setHeld(null);
      document.body.style.cursor = '';
      window.removeEventListener('pointermove', move);
      window.removeEventListener('pointerup', end);
      window.removeEventListener('pointercancel', end);
      window.removeEventListener('keydown', escape, true);
    };
    release.current = stop;
    setHeld({ id: left.id, shares: between(left, right, 0) });
    document.body.style.cursor = 'col-resize';
    window.addEventListener('pointermove', move);
    window.addEventListener('pointerup', end);
    window.addEventListener('pointercancel', end);
    window.addEventListener('keydown', escape, true);
  };

  const even = (left: MixPart, right: MixPart) => grab?.()(between(left, right, (right.share - left.share) / 2));

  const press = (event: KeyboardEvent<HTMLSpanElement>, left: MixPart, right: MixPart) => {
    const direction = { ArrowLeft: -1, ArrowDown: -1, ArrowRight: 1, ArrowUp: 1 }[event.key];
    if (!direction || !grab) return;
    event.preventDefault();
    const step = direction * (event.shiftKey ? 5 : 1);
    const adjust = grab();
    // 权重很小时一个百分点凑不出整数，多走几步，保证按一下就有变化。
    for (let delta = step; Math.abs(delta) <= 100; delta += step) if (adjust(between(left, right, delta))) return;
  };

  if (visible.length === 0)
    return (
      <div data-empty className="cb-mix cb-faint flex items-center justify-center text-xs">
        没有可用的通道
      </div>
    );
  return (
    <div
      ref={bar}
      data-lit={lit || undefined}
      data-held={held ? '' : undefined}
      onPointerLeave={() => onActive(null)}
      style={{ '--gap': `${gap}px`, '--gaps': `${gap * (visible.length - 1)}px` } as CSSProperties}
      className="cb-mix"
    >
      {placed.map(({ part, share, at, index }) => (
        <span
          key={part.id}
          aria-hidden="true"
          data-state={part.state}
          data-gone={share === 0 || undefined}
          data-quiet={(held ? !held.shares.has(part.id) : active !== null && active !== part.id) || undefined}
          onPointerEnter={(event) => event.pointerType !== 'touch' && !held && onActive(part.id)}
          onClick={() => onOpen(part.id)}
          style={{ '--at': at, '--share': share, '--i': index, '--level': levelOf(part.share, most) } as CSSProperties}
          className="cb-mix-part @container/mix"
        >
          <span className="cb-mix-text">
            <span translate="no" className="cb-mix-name">
              {part.name}
            </span>
            {known && <span className="cb-mix-share">{percentOf(part.percent)}</span>}
          </span>
        </span>
      ))}
      {grab &&
        placed
          .filter(({ share }) => share > 0)
          .map(({ part: left, at, share, index }, order, shown) => {
            const right = shown[order + 1]?.part;
            if (!right) return null;
            const { minLeft, maxLeft } = bounds(left, right);
            return (
              <Fragment key={left.id}>
                <span
                  role="slider"
                  tabIndex={0}
                  aria-label={`${left.name} 和 ${right.name} 的分界线`}
                  aria-orientation="horizontal"
                  aria-valuemin={minLeft}
                  aria-valuemax={maxLeft}
                  aria-valuenow={left.share}
                  aria-valuetext={`${left.name} ${percentOf(left.percent)}，${right.name} ${percentOf(right.percent)}`}
                  data-held={held?.id === left.id || undefined}
                  onPointerDown={(event) => drag(event, left, right)}
                  onDoubleClick={() => even(left, right)}
                  onKeyDown={(event) => press(event, left, right)}
                  style={{ '--at': at + share, '--i': index } as CSSProperties}
                  className={cn('cb-mix-edge', visible.length > 12 && 'cb-mix-edge-tight')}
                />
              </Fragment>
            );
          })}
    </div>
  );
}
