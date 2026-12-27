import { useEffect, useRef } from 'react';
import { PiButton, type PiState } from '@/components/shared/PiMascot';
import { cn } from '@/lib/utils';

/** 脚底到画布下边的留白，占画布的比例。 */
const FOOT_GAP = 0.095;

/** 接线员 π 坐在总机的上沿，接通新的请求时跳一下。 */
export function Operator({ state, greeting, beat, size = 76, className }: {
  state: PiState;
  greeting: string;
  /** 最新一次请求的编号，变了就跳。 */
  beat?: number;
  size?: number;
  className?: string;
}) {
  const seat = useRef<HTMLDivElement>(null);
  const heard = useRef(beat);
  useEffect(() => {
    const last = heard.current;
    heard.current = beat;
    if (last === undefined || beat === undefined || beat <= last) return;
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return;
    seat.current?.animate?.(
      [
        { transform: 'translateY(0) scale(1, 1)' },
        { transform: 'translateY(0) scale(1.06, .92)', offset: 0.18 },
        { transform: 'translateY(-14px) scale(.97, 1.05)', offset: 0.48 },
        { transform: 'translateY(0) scale(1.05, .94)', offset: 0.78 },
        { transform: 'translateY(0) scale(1, 1)' },
      ],
      { duration: 520, easing: 'cubic-bezier(.3,.7,.4,1)' },
    );
  }, [beat]);
  return (
    <div
      ref={seat}
      // 缩放时以脚底为准，脚始终落在面板的边上。
      style={{ marginBottom: -size * FOOT_GAP, transformOrigin: `50% ${(1 - FOOT_GAP) * 100}%` }}
      className={cn('absolute bottom-full z-[1] flex', className)}
    >
      <PiButton state={state} size={size} greeting={greeting} />
    </div>
  );
}
