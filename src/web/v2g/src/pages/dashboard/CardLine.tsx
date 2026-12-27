import type { CSSProperties, ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { LampNote, LineLamp, type LampState } from '@/components/shared/Lamps';
import { RowFailure, type Failure } from '@/components/shared/RowFailure';

/** 仪表盘卡片里的一行，点开是 to。上面是名称和数值，下面是说明和次要的数值；没做成的事占用下面一行。 */
export function CardLine({
  to,
  index = 0,
  lamp,
  waiting,
  name,
  value,
  note,
  aside,
  failure,
  dim,
  control,
}: {
  to: string;
  /** 从上到下第几行，几行一起等待时，灯依次呼吸。 */
  index?: number;
  lamp?: LampState;
  /** 正在等结果。 */
  waiting?: boolean;
  name: ReactNode;
  value?: ReactNode;
  note?: ReactNode;
  aside?: ReactNode;
  failure?: Failure;
  dim?: boolean;
  /** 写 null 时留出同样宽的位置，几行的数值才对得齐。 */
  control?: ReactNode;
}) {
  return (
    <li className="cb-line -mx-3 flex min-h-14 items-center gap-3 px-3 py-1.5" style={{ '--i': index } as CSSProperties}>
      {lamp && <LineLamp state={lamp} waiting={waiting} />}
      <div className="min-w-0 flex-1">
        <Link to={to} data-line-main data-dim={dim} className="block">
          <span className="flex items-baseline justify-between gap-3 text-control">
            <span className="min-w-0 truncate font-semibold">{name}</span>
            {lamp && <LampNote state={lamp} />}
            {value && <span className="cb-muted shrink-0 tabular-nums">{value}</span>}
          </span>
          {!failure && (note || aside) && (
            <span className="cb-faint flex items-baseline justify-between gap-3 text-xs">
              <span className="min-w-0 truncate">{note}</span>
              {aside && <span className="shrink-0 tabular-nums">{aside}</span>}
            </span>
          )}
        </Link>
        {failure && <RowFailure failure={failure} />}
      </div>
      {control !== undefined && <div className="flex w-8 shrink-0 justify-end">{control}</div>}
    </li>
  );
}
