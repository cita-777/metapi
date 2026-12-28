import type { CSSProperties } from 'react';
import type { LampState } from '@/components/shared/Lamps';
import { cn } from '@/lib/utils';
import type { InsightLog } from '../../../../api';
import { formatDurationMs } from '../../../../domain/displayFormat';
import { spanOf, ticksOf, type TimeScale } from './timeScale';

/** 一次调用花了多久：细线是在等第一个字，粗线是在输出。同一页的都从同一条线出发，长短可以直接比。 */
export function SpeedLine({
  log,
  state,
  scale,
  className,
}: {
  log: Pick<InsightLog, 'latencyMs' | 'firstByteLatencyMs'>;
  state: LampState;
  scale: TimeScale;
  className?: string;
}) {
  const { first, end, beyond } = spanOf(log, scale);
  return (
    <span
      data-state={state}
      style={{ '--first': first, '--end': end, '--steps': ticksOf(scale).length - 1 } as CSSProperties}
      className={cn('cb-speed', className)}
    >
      <span aria-hidden="true" className="cb-speed-line">
        {first > 0 && <span className="cb-speed-wait" />}
        <span data-beyond={beyond || undefined} className="cb-speed-run" />
      </span>
      <span
        title={first > 0 ? `首字 ${formatDurationMs(log.firstByteLatencyMs)}` : undefined}
        className={cn('cb-speed-value tabular-nums', beyond && 'font-semibold text-foreground')}
      >
        {formatDurationMs(log.latencyMs)}
      </span>
    </span>
  );
}

/** 写在日期那一行的刻度，和下面每一行的竖线对齐。 */
export function SpeedAxis({ scale }: { scale: TimeScale }) {
  return (
    <span aria-hidden="true" className="cb-log pointer-events-none absolute inset-0 @max-xl/paper:hidden">
      <span className="cb-speed-axis [grid-area:speed]">
        {ticksOf(scale).map((ms) => (
          <span key={ms} style={{ '--at': ms / scale.cap } as CSSProperties}>
            {ms === 0 ? 0 : `${ms / 1000} s`}
          </span>
        ))}
      </span>
    </span>
  );
}
