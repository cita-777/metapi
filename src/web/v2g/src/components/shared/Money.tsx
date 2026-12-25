import { cn } from '@/lib/utils';
import { formatUsd } from '../../../../domain/displayFormat';

/** 有效数字用正文色，货币符号、小数和缩写单位用浅色。不足 1 美元时小数才是重点，不变浅。 */
function split(text: string): [sign: string, main: string, rest: string] {
  const match = /^(-?\$)([\d,]+)(\.\d+)?([KMBT])?$/.exec(text);
  if (!match) return ['', text, ''];
  const [, sign = '', whole = '', decimals = '', unit = ''] = match;
  if (unit) return [sign, whole + decimals, unit];
  return whole === '0' ? [sign, whole + decimals, ''] : [sign, whole, decimals];
}

/** 金额。完整数值放在 title。 */
export function Money({
  value,
  compact = false,
  className,
}: {
  value: number;
  compact?: boolean;
  className?: string;
}) {
  const [sign, main, rest] = split(formatUsd(value, { compact }));
  return (
    <span
      translate="no"
      title={formatUsd(value, { exact: true })}
      className={cn('whitespace-nowrap tabular-nums', className)}
    >
      {sign && <span className="cb-faint font-normal">{sign}</span>}
      {main}
      {rest && <span className="cb-faint font-normal">{rest}</span>}
    </span>
  );
}
