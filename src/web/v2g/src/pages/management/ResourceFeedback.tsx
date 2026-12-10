import { Button } from '@/components/ui/button';

export function ResourceFeedback({ loading, error, notice, retry }: {
  loading?: boolean;
  error?: string | Error | null;
  notice?: string;
  retry?: () => void;
}) {
  return <>
    {loading && <p role="status" className="cb-muted text-sm">正在读取服务器数据…</p>}
    {notice && <p role="status" className="cb-pane p-3 text-sm">{notice}</p>}
    {error && <div role="alert" className="rounded-xl bg-[var(--cb-down-soft)] p-3 text-sm text-[var(--cb-down)]">
      {error instanceof Error ? error.message : error}
      {retry && <Button variant="ghost" size="sm" onClick={retry}>重试</Button>}
    </div>}
  </>;
}
