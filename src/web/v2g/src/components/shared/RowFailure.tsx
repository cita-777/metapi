import { useLayoutEffect, useRef, useState } from 'react';
import { cn } from '@/lib/utils';
import { ErrorText, useErrorText } from './ErrorText';

/** 一行里没有做成的事。 */
export interface Failure {
  /** 例如“没有停用”。 */
  what: string;
  error: string | Error;
  retry?: () => void;
}

/**
 * 没做成的原因就写在这一行，占副标题的位置。固定一行高，不把别的行往下推；写不下时点一下展开。
 * 行高要和它换下的副标题一样。放在整行按钮外面，才能单独点“重试”和选中文字。
 */
export function RowFailure({ failure, className }: { failure: Failure; className?: string }) {
  const { what, error, retry } = failure;
  const reason = useErrorText()(error);
  const text = useRef<HTMLSpanElement>(null);
  const [cut, setCut] = useState(false);
  const [open, setOpen] = useState(false);
  // cut 改变时，文字会在普通内容和按钮之间切换，需要重新观察新的节点。
  useLayoutEffect(() => {
    const { current } = text;
    if (!current || open) return;
    const measure = () => setCut(current.scrollWidth > current.clientWidth);
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(measure);
    observer.observe(current);
    return () => observer.disconnect();
  }, [what, reason, open, cut]);
  const words = (
    <span ref={text} className={cn('block', open ? 'break-words' : 'truncate')}>
      {`${what}：`}
      <ErrorText error={error} />
    </span>
  );
  return (
    <p
      role="alert"
      className={cn('relative z-[1] flex min-w-0 items-baseline gap-2 text-xs text-[var(--cb-down)]', className)}
    >
      {cut ? (
        <button
          type="button"
          aria-expanded={open}
          title={open ? undefined : reason}
          onClick={() => setOpen(!open)}
          className="min-w-0 cursor-pointer rounded-sm text-left outline-none select-text focus-visible:ring-2 focus-visible:ring-ring"
        >
          {words}
        </button>
      ) : (
        <span className="min-w-0">{words}</span>
      )}
      {retry && (
        <button
          type="button"
          onClick={retry}
          className="relative shrink-0 cursor-pointer rounded-sm font-semibold underline underline-offset-4 outline-none after:absolute after:-inset-2 after:content-[''] focus-visible:ring-2 focus-visible:ring-ring"
        >
          重试
        </button>
      )}
    </p>
  );
}
