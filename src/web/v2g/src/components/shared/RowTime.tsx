import { createContext, useContext } from 'react';
import { cn } from '@/lib/utils';
import { useI18n } from '../../../../i18n';
import { formatDateTimeLocal, formatDayLabel, formatTimeLocal, parseServerUtcDateTime } from '../../../../domain/displayFormat';

/**
 * 每一行的时间怎么写，由列表决定。
 * ditto：和上一行同一分钟，先不写，指到这一行再出现。dated：没有按天分组，日期写在时间前面。
 */
export const RowTiming = createContext({ ditto: false, dated: false });

/** 近两天写“今天”“昨天”，再早写月和日。 */
function shortDay(value: string, language: 'zh' | 'en'): string {
  const date = parseServerUtcDateTime(value);
  if (!date) return '';
  const days = Math.round((new Date().setHours(0, 0, 0, 0) - new Date(date).setHours(0, 0, 0, 0)) / 86_400_000);
  if (days === 0 || days === 1) return formatDayLabel(value, language);
  return new Intl.DateTimeFormat(language === 'zh' ? 'zh-CN' : 'en-US', { month: 'numeric', day: 'numeric' }).format(date);
}

/** 一条记录的时间，只写时和分，完整的日期在悬停提示里。 */
export function RowTime({ value, always, className }: { value: string | null | undefined; /** 不省略，写在一句话中间时用。 */ always?: boolean; className?: string }) {
  const { language } = useI18n();
  const { ditto, dated } = useContext(RowTiming);
  if (!value) return null;
  return (
    <time
      dateTime={value}
      title={formatDateTimeLocal(value)}
      data-ditto={(ditto && !always) || undefined}
      className={cn('cb-time cb-faint whitespace-nowrap tabular-nums first-letter:uppercase', className)}
    >
      {dated ? `${shortDay(value, language)} ${formatTimeLocal(value)}` : formatTimeLocal(value)}
    </time>
  );
}
