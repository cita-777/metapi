import { useId, useState } from 'react';
import { CalendarDays, ChevronLeft, ChevronRight } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/controls';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { formatDateTimeInputValue } from '../../../../dateTime';
import { useI18n } from '../../../../i18n';

type DatePrecision = 'date' | 'datetime';
const pad = (value: number) => String(value).padStart(2, '0');
const localDay = (date: Date) => `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;

/** 只验证/规范化本地输入，不做时区转换，也不把半成品交给页面查询。 */
export function normalizeLocalDateInput(value: string, precision: DatePrecision): string | null {
  const text = value.trim();
  if (!text) return '';
  const match = (precision === 'date'
    ? /^(\d{4})-(\d{2})-(\d{2})$/
    : /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})$/).exec(text);
  if (!match) return null;
  const [, y, m, d, h = '00', min = '00'] = match;
  // 用 UTC 校验公历日期，避免校验阶段提前应用 DST。页面仍按原 new Date(local)
  // 处理夏令时缺失/重复时刻，保持原 datetime-local 到查询参数的语义。
  const date = new Date(`${y}-${m}-${d}T00:00:00Z`);
  if (!Number.isFinite(date.getTime()) || Number(y) < 1 || date.getUTCFullYear() !== Number(y)
    || date.getUTCMonth() + 1 !== Number(m) || date.getUTCDate() !== Number(d)
    || Number(h) > 23 || Number(min) > 59) return null;
  return precision === 'date' ? `${y}-${m}-${d}` : `${y}-${m}-${d}T${h}:${min}`;
}

const INSTANT = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2})(?::[0-5]\d(?:\.\d{1,3})?)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/;

/** 地址兼容手填的本地时间和图表的精确时刻。先校验日历，避免 Date 自动进位到下个月。 */
export function readDateTime(text: string): string | null {
  const value = text.trim();
  const instant = INSTANT.exec(value);
  if (!instant) return normalizeLocalDateInput(value, 'datetime') || null;
  return normalizeLocalDateInput(instant[1]!, 'datetime') && Number.isFinite(Date.parse(value)) ? value : null;
}

/** 精确时刻只在显示和编辑时换成本地时间。回拨后的重复时刻补上时区，便于区分两个同名整点。 */
function localTime(value: string, editing = false): string {
  if (!INSTANT.test(value)) return value;
  const date = new Date(value);
  const local = formatDateTimeInputValue(date);
  if (editing) return local;
  const ms = date.getMilliseconds();
  const seconds = date.getSeconds() || ms ? ':' + pad(date.getSeconds()) : '';
  const fraction = ms ? '.' + String(ms).padStart(3, '0') : '';
  const offset = date.getTimezoneOffset();
  const zone = offset === new Date(local).getTimezoneOffset() ? ''
    : ' UTC' + (offset > 0 ? '-' : '+') + pad(Math.floor(Math.abs(offset) / 60)) + ':' + pad(Math.abs(offset) % 60);
  return local + seconds + fraction + zone;
}

export function DateTimePicker({ value, onChange, label, emptyLabel = label, precision = 'date', align = 'start', className }: {
  value: string;
  onChange(value: string): void;
  label: string;
  /** 没有选择日期时按钮上的文字；筛选栏里直接显示 label。 */
  emptyLabel?: string;
  precision?: DatePrecision;
  /** 日历和按钮的哪一边对齐。 */
  align?: 'start' | 'end';
  className?: string;
}) {
  const { t, language } = useI18n();
  const id = useId();
  const [open, setOpen] = useState(false);
  const input = localTime(value, true);
  const [draft, setDraft] = useState(input);
  const [error, setError] = useState(false);
  const [month, setMonth] = useState(() => new Date());
  const locale = language === 'en' ? 'en-US' : 'zh-CN';
  const format = precision === 'date' ? 'YYYY-MM-DD' : 'YYYY-MM-DD HH:mm';
  const monthTitle = new Intl.DateTimeFormat(locale, { year: 'numeric', month: 'long' }).format(month);
  const days = new Date(month.getFullYear(), month.getMonth() + 1, 0).getDate();
  const firstWeekday = new Date(month.getFullYear(), month.getMonth(), 1).getDay();
  const selectedDay = draft.slice(0, 10);
  const apply = () => {
    const next = normalizeLocalDateInput(draft, precision);
    if (next === null) { setError(true); return; }
    // 打开后直接确认时，不丢掉输入框未显示的秒数或时区。
    onChange(next === input ? value : next);
    setOpen(false);
  };
  return (
    <Popover open={open} onOpenChange={(next) => {
      if (next) {
        setDraft(input);
        setError(false);
        setMonth(input ? new Date(`${input.slice(0, 10)}T12:00:00`) : new Date());
      }
      setOpen(next);
    }}>
      <PopoverTrigger aria-label={t(label)} render={<Button variant="secondary" className={className} />}>
        <CalendarDays />
        <span translate="no">
          {localTime(value).replace('T', ' ') || t(emptyLabel)}
        </span>
      </PopoverTrigger>
      <PopoverContent aria-label={t(label)} align={align} className="w-80 max-w-[calc(100vw-2rem)] max-h-(--available-height) gap-0 overflow-hidden p-0" translate="no">
        <div data-slot="date-time-picker-body" className="min-h-0 overflow-y-auto overscroll-contain">
          <div className="flex flex-col gap-2.5 p-3.5 pb-2.5">
            <Input aria-label={t(label)} aria-invalid={error || undefined} aria-describedby={error ? `${id}-error` : undefined}
              placeholder={format} value={draft.replace('T', ' ')} autoComplete="off"
              onChange={(event) => { setDraft(event.target.value); setError(false); }}
              onKeyDown={(event) => {
                if (event.key === 'Enter' && !event.nativeEvent.isComposing && event.keyCode !== 229) {
                  event.preventDefault(); apply();
                }
              }} />
            <div className="flex items-center justify-between gap-2">
              <Button size="icon-sm" variant="ghost" aria-label={t('上个月')} onClick={() => setMonth(new Date(month.getFullYear(), month.getMonth() - 1, 1))}><ChevronLeft /></Button>
              <span className="text-sm font-semibold" aria-live="polite">{monthTitle}</span>
              <Button size="icon-sm" variant="ghost" aria-label={t('下个月')} onClick={() => setMonth(new Date(month.getFullYear(), month.getMonth() + 1, 1))}><ChevronRight /></Button>
            </div>
            <div className="grid grid-cols-7 justify-items-center gap-y-1" role="group" aria-label={t('选择日期')}>
              {Array.from({ length: 7 }, (_, day) => (
                <span key={`weekday-${day}`} className="text-xs text-muted-foreground" aria-hidden="true">
                  {new Intl.DateTimeFormat(locale, { weekday: 'narrow' }).format(new Date(2026, 0, 4 + day))}
                </span>
              ))}
              {Array.from({ length: firstWeekday }, (_, index) => <span key={`blank-${index}`} />)}
              {Array.from({ length: days }, (_, index) => {
                const day = new Date(month.getFullYear(), month.getMonth(), index + 1);
                const key = localDay(day);
                return <Button key={key} size="icon-sm" variant={selectedDay === key ? 'default' : 'ghost'}
                  aria-label={new Intl.DateTimeFormat(locale, { dateStyle: 'full' }).format(day)}
                  aria-pressed={selectedDay === key}
                  onClick={() => {
                    setDraft(precision === 'date' ? key : `${key}T${draft.slice(11) || '00:00'}`);
                    setError(false);
                  }}>{index + 1}</Button>;
              })}
            </div>
            {error && <p id={`${id}-error`} role="alert" className="text-xs text-destructive">{t('请输入有效的本地日期和时间')}</p>}
          </div>
        </div>
        <div className="flex shrink-0 justify-end gap-2 px-3.5 pb-3.5">
          <Button size="sm" variant="ghost" onClick={() => { onChange(''); setOpen(false); }}>{t('清除')}</Button>
          <Button size="sm" onClick={apply}>{t('应用')}</Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

/** 选了时间范围时写在筛选按钮后面的文字，没有选时为 null。 */
export const dateTimeRangeLabel = (from: string | null, to: string | null) =>
  from || to ? [from, to].map((value) => localTime(value ?? '').replace('T', ' ')).join(' – ') : null;

export function DateTimeRange({ from, to, onFromChange, onToChange }: {
  from: string; to: string; onFromChange(value: string): void; onToChange(value: string): void;
}) {
  return <div data-slot="date-time-range" className="flex min-w-0 flex-wrap items-center gap-2">
    <DateTimePicker label="起始时间" precision="datetime" value={from} onChange={onFromChange} />
    <span className="text-muted-foreground" aria-hidden="true">—</span>
    <DateTimePicker label="结束时间（不含）" precision="datetime" value={to} onChange={onToChange} />
  </div>;
}
