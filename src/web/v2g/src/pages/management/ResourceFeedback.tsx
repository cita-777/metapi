import { useEffect, useRef } from 'react';
import { ErrorText } from '@/components/shared/ErrorText';
import { Button } from '@/components/ui/button';

/** 读取失败（Error）可以重试；操作失败的原因是字符串，重新读取解决不了，不给重试。 */
export function ResourceFeedback({ loading, error, notice, retry }: {
  loading?: boolean;
  error?: string | Error | null;
  /** 后台任务的进度。操作成功的结果用浮动提示显示。 */
  notice?: string;
  retry?: () => void;
}) {
  const alert = useRef<HTMLDivElement>(null);
  const failure = typeof error === 'string' ? error : '';
  // 触发操作的按钮可能在页面下方，失败原因出现时滚动到看得见的位置。
  useEffect(() => {
    if (failure) alert.current?.scrollIntoView?.({ block: 'nearest' });
  }, [failure]);
  return <>
    {loading && <p role="status" className="cb-muted text-sm">正在读取…</p>}
    {notice && <p role="status" className="cb-pane p-3 text-sm">{notice}</p>}
    {error && <div ref={alert} role="alert" className="scroll-my-24 rounded-control bg-[var(--cb-down-soft)] px-4 py-3 text-sm break-words text-[var(--cb-down)]">
      <ErrorText error={error} expandable />
      {retry && error instanceof Error && <Button variant="ghost" size="sm" onClick={retry}>重试</Button>}
    </div>}
  </>;
}
