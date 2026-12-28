import { useState, type CSSProperties } from 'react';
import { useLampCursor } from '@/components/shared/Lamps';
import { Money } from '@/components/shared/Money';
import { useI18n } from '@/i18n';
import { formatDayLabel } from '../../../../domain/displayFormat';
import type { CheckinItem } from '../../../../domain/operationsContracts';
import { rewardSum, type Punch } from './checkinPresentation';

/** 这个连接最近一个月每天得到多少，正在看的那天是深色。点哪一天，就换成看哪一天。 */
export function CheckinHistory({
  cells,
  current,
  onOpen,
}: {
  /** 从旧到新，最后一格是今天。 */
  cells: readonly Punch[];
  /** 正在看的记录。 */
  current: CheckinItem;
  onOpen: (record: CheckinItem) => void;
}) {
  const { t, language } = useI18n();
  const [active, setActive] = useState<Punch | null>(null);
  const at = cells.findIndex((cell) => cell.record?.id === current.id);
  const { field, lamp } = useLampCursor(
    { items: cells, onActive: setActive, onOpen: (cell) => cell.record && onOpen(cell.record) },
    undefined,
    true,
    Math.max(0, at),
  );
  const peak = Math.max(...cells.map(({ reward }) => reward));
  const failed = cells.filter(({ record, state }) => record && state === 'error').length;
  const day = (time: number) => formatDayLabel(new Date(time).toISOString(), language);
  return (
    <section aria-label={t('最近的签到')} className="grid gap-3">
      <p className="flex items-baseline justify-between gap-4 text-control">
        <span className="font-semibold tabular-nums first-letter:uppercase">{active ? day(active.day) : `近 ${cells.length} 天`}</span>
        <span className="cb-muted truncate tabular-nums">
          {active ? (
            active.reward > 0 ? <span className="font-semibold text-[var(--cb-text)]">+<Money value={active.reward} /></span> : active.status
          ) : (
            <>
              {failed > 0 && <span className="mr-3 text-[var(--cb-down)]">{`${failed} 次失败`}</span>}
              <span className="font-semibold text-[var(--cb-text)]">+<Money value={rewardSum(cells)} /></span>
            </>
          )}
        </span>
      </p>
      <div {...field} aria-label={t('每天的签到结果')} className="cb-days">
        {cells.map((cell, index) => (
          <button
            key={cell.id}
            {...lamp({ ...cell, name: day(cell.day) }, index)}
            aria-pressed={index === at}
            className="cb-days-day outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <span
              data-state={cell.state}
              data-empty={!cell.record || undefined}
              style={{ '--share': peak > 0 ? cell.reward / peak : 0 } as CSSProperties}
              className="cb-days-bar"
            />
          </button>
        ))}
      </div>
    </section>
  );
}
