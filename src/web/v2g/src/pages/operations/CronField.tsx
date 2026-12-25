import { useState } from 'react';
import { Choice } from '@/components/shared/ManagementUi';
import { Input } from '@/components/ui/controls';

/** 能整除 24 的间隔才是真正的“每隔几小时”，其他间隔每天零点会重新计时。 */
const HOURS = [1, 2, 3, 4, 6, 8, 12];

export type CronPlan =
  | { mode: 'daily'; time: string }
  | { mode: 'hourly'; hours: number }
  | { mode: 'custom' };

/** 把常见的 Cron 表达式读成“每天几点”或“每隔几小时”，其余按自定义处理。 */
export function readCron(expression: string): CronPlan {
  const daily = /^(\d{1,2}) (\d{1,2}) \* \* \*$/.exec(expression.trim());
  if (daily && Number(daily[1]) < 60 && Number(daily[2]) < 24)
    return { mode: 'daily', time: `${daily[2]!.padStart(2, '0')}:${daily[1]!.padStart(2, '0')}` };
  const hourly = /^0 \*(?:\/(\d{1,2}))? \* \* \*$/.exec(expression.trim());
  const hours = hourly ? Number(hourly[1] ?? 1) : 0;
  if (HOURS.includes(hours)) return { mode: 'hourly', hours };
  return { mode: 'custom' };
}

/** 用一句话写出执行时间，例如“每天 08:00”。 */
export function cronLabel(expression: string): string {
  const plan = readCron(expression);
  if (plan.mode === 'daily') return `每天 ${plan.time}`;
  if (plan.mode === 'hourly') return plan.hours === 1 ? '每小时' : `每 ${plan.hours} 小时`;
  return expression;
}

function dailyCron(time: string) {
  const [hour, minute] = time.split(':');
  return `${Number(minute)} ${Number(hour)} * * *`;
}

function hourlyCron(hours: number) {
  return hours === 1 ? '0 * * * *' : `0 */${hours} * * *`;
}

/** 定时任务的执行时间。常用的选一下就行，只有特殊安排才需要写 Cron 表达式。 */
export function CronField({
  id,
  label,
  value,
  onChange,
  ...described
}: {
  id?: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  'aria-invalid'?: boolean;
  'aria-describedby'?: string;
}) {
  const plan = readCron(value);
  const [custom, setCustom] = useState(plan.mode === 'custom');
  const mode = custom ? 'custom' : plan.mode;
  return (
    <div className="space-y-1.5">
      <div className="grid grid-cols-2 gap-2">
        <Choice
          label={`${label}的频率`}
          value={mode}
          onChange={(next) => {
            setCustom(next === 'custom');
            if (next === 'daily' && plan.mode !== 'daily') onChange('0 8 * * *');
            if (next === 'hourly' && plan.mode !== 'hourly') onChange(hourlyCron(6));
          }}
          options={[
            { value: 'daily', label: '每天' },
            { value: 'hourly', label: '每隔几小时' },
            { value: 'custom', label: '自定义 Cron' },
          ]}
        />
        {mode === 'daily' && plan.mode === 'daily' ? (
          <Input
            {...described}
            id={id}
            aria-label={label}
            type="time"
            required
            value={plan.time}
            onChange={(event) => {
              if (event.target.value) onChange(dailyCron(event.target.value));
            }}
          />
        ) : mode === 'hourly' && plan.mode === 'hourly' ? (
          <Choice
            label={label}
            value={String(plan.hours)}
            onChange={(hours) => onChange(hourlyCron(Number(hours)))}
            options={HOURS.map((hours) => ({ value: String(hours), label: `每 ${hours} 小时` }))}
          />
        ) : (
          <Input
            {...described}
            id={id}
            aria-label={label}
            required
            className="font-mono"
            placeholder="0 8 * * *"
            value={value}
            onChange={(event) => onChange(event.target.value)}
          />
        )}
      </div>
      {mode === 'custom' && (
        <p className="cb-faint text-xs leading-relaxed">
          分 时 日 月 周，例如 30 8 * * 1 是每周一 08:30
        </p>
      )}
    </div>
  );
}
