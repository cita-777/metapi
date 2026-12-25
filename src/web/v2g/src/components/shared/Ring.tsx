import type { ReactNode } from 'react';
import { cn } from '@/lib/utils';

/** 剩余比例圆环。剩余越少颜色越醒目，中间写数值。 */
export function Ring({
  value,
  label,
  size = 76,
  children,
  className,
}: {
  /** 剩余百分比，0 到 100。 */
  value: number;
  /** 读屏名称，要包含数值。 */
  label: string;
  size?: number;
  children?: ReactNode;
  className?: string;
}) {
  const stroke = Math.max(4, Math.round(size * 0.09));
  const radius = (size - stroke) / 2;
  const length = 2 * Math.PI * radius;
  const share = Math.max(0, Math.min(100, value)) / 100;
  return (
    <span
      role="img"
      aria-label={label}
      style={{ width: size, height: size }}
      className={cn(
        'relative inline-grid shrink-0 place-items-center',
        value <= 10 ? 'text-[var(--cb-down)]' : value <= 30 ? 'text-[var(--cb-warn)]' : 'text-[var(--cb-text)]',
        className,
      )}
    >
      <svg width={size} height={size} aria-hidden="true" className="absolute inset-0 -rotate-90">
        <circle cx={size / 2} cy={size / 2} r={radius} fill="none" stroke="var(--cb-well)" strokeWidth={stroke} />
        {share > 0 && (
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="currentColor"
            strokeWidth={stroke}
            strokeLinecap="round"
            strokeDasharray={`${length * share} ${length}`}
          />
        )}
      </svg>
      <span aria-hidden="true" className="relative font-semibold tracking-[-0.02em] tabular-nums">
        {children}
      </span>
    </span>
  );
}
