import { useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { useLampCursor } from '@/components/shared/Lamps';
import { useI18n } from '@/i18n';
import { cn } from '@/lib/utils';
import { siteBeside } from '../../../../domain/connectionLabel';
import type { Punch } from './checkinPresentation';

/** 连接再多就换个方向：面板是横的，一行一天、一列一个连接才放得下。 */
const MAX_NAMED = 12;
/** 一行一天时最多看几天。 */
const MAX_DAY_LINES = 10;
/** 窄的时候只看最近两周。 */
const NARROW_DAYS = 14;

interface Line {
  id: string;
  label: ReactNode;
  cells: Punch[];
  dim?: boolean;
}

/** 打卡表：亮着的孔是签到成功，越亮奖励越多；红的是失败，暗的是跳过，小点是没有签到。 */
export function PunchCard({
  rows,
  days: allDays,
  selected,
  active,
  onActive,
  onOpen,
  onSelect,
}: {
  /** 一行一个连接，从旧到新。 */
  rows: readonly Punch[][];
  days: readonly number[];
  /** 正在只看哪个连接的记录。 */
  selected: string | null;
  active: Punch | null;
  onActive: (punch: Punch | null) => void;
  onOpen: (punch: Punch) => void;
  onSelect: (accountId: string | null) => void;
}) {
  const { t, language } = useI18n();
  const container = useRef<HTMLDivElement>(null);
  const [narrow, setNarrow] = useState(false);
  useLayoutEffect(() => {
    const node = container.current;
    if (!node || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(([entry]) => {
      const width = entry.contentRect.width;
      if (width <= 0) return;
      const rootFontSize = Number.parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
      setNarrow(width < 34 * rootFontSize);
    });
    observer.observe(node);
    return () => observer.disconnect();
  }, []);
  // 与 @container punch 的断点一致。首帧由 data-old 隐藏，量到宽度后键盘也只遍历可见日期。
  const named = rows.length <= MAX_NAMED;
  const days = named && narrow ? allDays.slice(-NARROW_DAYS) : allDays;
  const last = days.length - 1;
  const dayNames = useMemo(() => {
    const format = new Intl.DateTimeFormat(language === 'zh' ? 'zh-CN' : 'en-US', { month: 'numeric', day: 'numeric' });
    return new Map(allDays.map((day) => [day, day === allDays.at(-1) ? t('今天') : format.format(day)]));
  }, [allDays, language, t]);
  const activeDay = active ? days.indexOf(active.day) : -1;
  const lines: Line[] = named
    ? rows.map((cells) => {
        const { account } = cells[0]!;
        const id = String(account.id);
        const site = siteBeside(account.displayName, account.site.name);
        const lit = active ? active.account.id === account.id : id === selected;
        return {
          id,
          cells: narrow ? cells.slice(-NARROW_DAYS) : cells,
          dim: selected !== null && id !== selected,
          label: (
            <button
              type="button"
              translate="no"
              aria-pressed={id === selected}
              title={`${account.displayName} ${site}`.trim()}
              onClick={() => onSelect(id === selected ? null : id)}
              className={cn(
                'ml-auto flex h-full max-w-full min-w-0 cursor-pointer items-center gap-1.5 rounded-sm outline-none transition-colors duration-150 hover:text-[var(--cb-text)] focus-visible:ring-2 focus-visible:ring-ring',
                lit ? 'text-[var(--cb-text)]' : (active || selected !== null) ? 'cb-faint' : 'cb-muted',
              )}
            >
              <span className="min-w-0 shrink truncate">{account.displayName}</span>
              {site && <span className="cb-faint min-w-0 shrink-[3] truncate">{site}</span>}
            </button>
          ),
        };
      })
    : days
        .map((day, index) => ({
          id: String(day),
          cells: rows.map((cells) => cells[index]!),
          label: (
            <span className={cn('tabular-nums', index === activeDay || (activeDay < 0 && index === last) ? 'text-[var(--cb-text)]' : 'cb-faint')}>
              {dayNames.get(day)}
            </span>
          ),
        }))
        .reverse()
        .slice(0, MAX_DAY_LINES);
  const size = lines[0]?.cells.length ?? 0;
  const cells = lines.flatMap((line) => line.cells);
  const { field, lamp } = useLampCursor({ items: cells, onActive, onOpen }, () => size, true, named ? last : 0);
  /** 窄的时候不显示的一列。 */
  const old = (index: number) => (named && index < size - NARROW_DAYS ? '' : undefined);
  return (
    <div ref={container} className="@container/punch flex min-w-0 flex-col justify-center">
      <div
        style={{ '--all': size, '--fewer': named ? Math.min(size, NARROW_DAYS) : size } as CSSProperties}
        className={cn('cb-punch', !named && 'cb-punch-days')}
      >
        {named && (
          <div aria-hidden="true" className="cb-punch-axis cb-faint tabular-nums">
            {days.map((day, index) => {
              // 每隔一周写一个日期。指到哪一天就写哪一天，挨着的让开。
              const mark = index === activeDay || ((last - index) % 7 === 0 && (activeDay < 0 || Math.abs(index - activeDay) > 2));
              return (
                <span key={day} data-old={old(index)}>
                  {mark && <span className={cn((index === activeDay || (activeDay < 0 && index === last)) && 'text-[var(--cb-text)]')}>{dayNames.get(day)}</span>}
                </span>
              );
            })}
          </div>
        )}
        <div className="cb-punch-names">
          {lines.map((line) => (
            <div key={line.id} className="min-w-0">{line.label}</div>
          ))}
        </div>
        <div {...field} aria-label={t('每个连接每天的签到结果')} className="cb-punch-field cb-lamp-sweep">
          <span aria-hidden="true" className="cb-punch-today" />
          {lines.map((line, row) => (
            <div key={line.id} data-row data-dim={line.dim || undefined} className="contents">
              {line.cells.map((cell, index) => (
                <button
                  key={cell.id}
                  {...lamp(cell, row * size + index)}
                  translate="no"
                  aria-label={[cell.name, dayNames.get(cell.day), t(cell.status)].join(language === 'zh' ? '，' : ', ')}
                  data-old={old(index)}
                  className="cb-punch-cell outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <span
                    data-state={cell.waiting ? undefined : cell.state}
                    data-empty={(!cell.record && !cell.waiting && cell.state === 'off') || undefined}
                    style={{ '--level': cell.state === 'on' ? 0.35 + cell.level * 0.65 : 1, '--i': row } as CSSProperties}
                    className={cn('cb-lamp cb-lamp-dot cb-punch-hole', cell.waiting && 'cb-lamp-wait')}
                  />
                </button>
              ))}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
