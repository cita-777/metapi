import type { ReactNode } from 'react';
import { CorbelLand } from '@/components/ui/corbel-dashboard';
import { cn } from '@/lib/utils';
import { formatCompactNumber, formatCompactUsd } from '../../../../domain/displayFormat';

/** 仪表盘卡片：标题在左，切换和操作在右。 */
export function ChartCard({ index, title, controls, className, children }: {
  index: number;
  title: string;
  controls?: ReactNode;
  className?: string;
  children: ReactNode;
}) {
  return (
    <CorbelLand
      index={index}
      label={title}
      className={cn('cb-pane col-span-12 p-5 max-sm:p-4', className)}
    >
      <header className="mb-3 flex min-h-8 flex-wrap items-center justify-between gap-x-3 gap-y-2">
        <h2 className="text-base font-semibold">{title}</h2>
        {controls && <div className="flex flex-wrap items-center gap-1.5">{controls}</div>}
      </header>
      {children}
    </CorbelLand>
  );
}

/** 图表标题栏里的合计。没有数据时不显示。 */
export function CardTotal({ metric, value }: { metric: 'spend' | 'calls' | 'tokens'; value: number }) {
  if (!Number.isFinite(value) || value <= 0) return null;
  return (
    <span className="cb-muted mr-2 text-xs tabular-nums">
      {`合计 ${metric === 'spend' ? formatCompactUsd(value) : formatCompactNumber(value)}`}
    </span>
  );
}
