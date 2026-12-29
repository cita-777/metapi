import { useLayoutEffect, useRef, type FocusEvent, type ReactNode, type RefObject } from 'react';
import { cn } from '@/lib/utils';
import { ErrorText } from './ErrorText';

function revealAction({ currentTarget: strip, target }: FocusEvent<HTMLDivElement>) {
  if (!strip.contains(target) || !target.matches(':focus-visible')) return;
  const bounds = strip.getBoundingClientRect();
  const button = target.getBoundingClientRect();
  // 按钮只露出一角时，浏览器也可能不滚动。避开与内边距等宽的渐隐区，只横移操作条中段。
  const fade = Number.parseFloat(getComputedStyle(strip).paddingLeft);
  if (button.left < bounds.left + fade || button.right > bounds.right - fade) {
    strip.scrollLeft += button.left - bounds.left + (button.width - bounds.width) / 2;
  }
}

/** 浮在页面底部的墨色操作条，例如批量操作、保存没有保存的改动。要直接放在长内容的容器里，才能一直吸在底部。 */
export function InkDock({
  label,
  start,
  end,
  alert,
  returnTo,
  className,
  children,
}: {
  label: string;
  /** 固定在最左边的状态，例如“已选 3”。 */
  start: ReactNode;
  /** 固定在最右边的按钮。按钮多的时候只有中间的部分横向滚动。 */
  end?: ReactNode;
  /** 操作失败的原因，显示在操作条上方。 */
  alert?: ReactNode | Error | null;
  /** 操作条收起时，原来在里面的焦点回到这里。 */
  returnTo?: RefObject<HTMLElement | null>;
  className?: string;
  children: ReactNode;
}) {
  const dock = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const { current } = dock;
    return () => {
      const back = returnTo?.current;
      if (!back || !current?.contains(document.activeElement)) return;
      // 页面停在原处，不滚回去找那个按钮。用键盘时要看得见焦点在哪，才滚过去。
      back.focus({ preventScroll: true });
      if (back.matches(':focus-visible')) back.scrollIntoView?.({ block: 'nearest' });
    };
  }, [returnTo]);
  return (
    <div
      ref={dock}
      className={cn(
        'pointer-events-none sticky bottom-5 z-20 mt-4 flex flex-col items-center gap-2',
        className,
      )}
    >
      {alert && (
        <p
          role="alert"
          className="cb-float pointer-events-auto max-h-40 max-w-[min(36rem,100%)] overflow-y-auto rounded-[18px] px-5 py-3 text-xs leading-relaxed font-medium break-words text-[var(--cb-down)]"
        >
          {typeof alert === 'string' || alert instanceof Error ? (
            <ErrorText error={alert} expandable />
          ) : (
            alert
          )}
        </p>
      )}
      <div
        role="toolbar"
        aria-label={label}
        className="cb-ocean cb-ink cb-lifted pointer-events-auto flex max-w-full items-center rounded-full! py-1.5 pr-1.5 pl-5"
      >
        <span className="shrink-0 text-control font-semibold whitespace-nowrap tabular-nums">{start}</span>
        <div
          onFocus={revealAction}
          className="-my-1.5 flex min-w-0 items-center gap-1 overflow-x-auto px-2 py-1.5 max-sm:gap-0 max-sm:[&_button]:px-2 [mask-image:linear-gradient(to_right,transparent,#000_0.5rem,#000_calc(100%-0.5rem),transparent)] [scrollbar-width:none]"
        >
          {children}
        </div>
        {end}
      </div>
    </div>
  );
}
