import { cn } from '@/lib/utils';
import type { LampState } from './Lamps';

/** 名称的第一个字，跳过开头的标点。大写 I 只是一道竖线，会被当成一盏灯，保留小写。 */
function initialOf(name: string): string {
  const first = [...name].find((char) => /[\p{L}\p{N}\p{Extended_Pictographic}]/u.test(char)) ?? '#';
  return /i/i.test(first) ? 'i' : first.toUpperCase();
}

/** 字标：没有图标时用名称的第一个字代替，不垫底色。有问题时字的颜色跟着变。 */
export function Monogram({
  name,
  size = 32,
  state = 'on',
  className,
}: {
  name: string;
  size?: number;
  state?: LampState;
  className?: string;
}) {
  const initial = initialOf(name);
  // 汉字撑满字框，字母只到大写高度，放大后两者看起来一样大。
  const scale = /\p{Script=Latin}|\p{N}/u.test(initial) ? 0.84 : 0.7;
  return (
    <span
      aria-hidden="true"
      translate="no"
      style={{ width: size, height: size, fontSize: Math.round(size * scale) }}
      className={cn(
        'inline-grid shrink-0 place-items-center leading-none font-semibold tracking-normal select-none',
        state === 'warn' && 'text-[var(--lamp-warn)]',
        state === 'error' && 'text-[var(--lamp-error)]',
        state === 'off' && 'text-[var(--cb-faint)]',
        className,
      )}
    >
      {initial}
    </span>
  );
}
