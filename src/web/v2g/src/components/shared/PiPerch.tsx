import { cn } from '@/lib/utils';
import { PiMascot, type PiState } from './PiMascot';

/** 脚底到画布下边的留白，占画布的比例。 */
const FOOT_GAP = 0.095;

/** π 坐在墨色面板的上沿。面板要相对定位。 */
export function PiPerch({
  state = 'idle',
  size = 112,
  className,
}: {
  state?: PiState;
  size?: number;
  className?: string;
}) {
  return (
    <span
      // 缩放时以脚底为准，脚始终落在面板的边上。
      style={{ marginBottom: -size * FOOT_GAP, transformOrigin: `50% ${(1 - FOOT_GAP) * 100}%` }}
      className={cn('pointer-events-none absolute bottom-full z-[1] flex', className)}
    >
      <PiMascot state={state} size={size} follow />
    </span>
  );
}
