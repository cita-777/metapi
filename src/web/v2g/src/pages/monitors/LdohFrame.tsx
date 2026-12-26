import { useEffect, useState, type ReactNode } from 'react';
import { useDomainResource } from '@/app/domainResources';
import { ErrorText } from '@/components/shared/ErrorText';
import { Waiting } from '@/components/shared/Lamps';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { api } from '../../../../api';

function Notice({ role, text, children }: { role: 'alert' | 'status'; text: ReactNode; children: ReactNode }) {
  return (
    <div className="grid flex-1 place-items-center p-6">
      <div role={role} className="flex flex-col items-center gap-4 text-center text-sm">
        <p>{text}</p>
        <div className="flex flex-wrap justify-center gap-2">{children}</div>
      </div>
    </div>
  );
}

/** 经服务端代理打开的 LDOH。要先换到监控会话，会话过期后重新换一次。 */
export function LdohFrame({ onReload, onUpdateCookie }: { onReload: () => void; onUpdateCookie: () => void }) {
  const session = useDomainResource([], (signal) => api.initMonitorSession({ signal }));
  const [expired, setExpired] = useState(false);
  const [frameState, setFrameState] = useState<'loading' | 'loaded' | 'unavailable'>('loading');
  const [slow, setSlow] = useState(false);

  useEffect(() => {
    if (!session.data) return;
    setExpired(false);
    const timer = window.setTimeout(() => setExpired(true), Math.max(0, Date.parse(session.data.expiresAt) - Date.now()));
    return () => window.clearTimeout(timer);
  }, [session.data]);

  useEffect(() => {
    if (!session.data) return;
    const timer = window.setTimeout(() => setSlow(true), 8000);
    return () => window.clearTimeout(timer);
  }, [session.data]);

  if (session.error || expired) return (
    <Notice role="alert" text={expired ? '页面已过期' : <ErrorText error={session.error} expandable />}>
      <Button size="sm" disabled={session.loading || session.refreshing} onClick={() => void session.reload()}>
        重新打开
      </Button>
    </Notice>
  );

  if (frameState === 'unavailable') return (
    <Notice role="status" text="LDOH 没有打开">
      <Button size="sm" onClick={onReload}>
        重试
      </Button>
      <Button size="sm" variant="ghost" onClick={onUpdateCookie}>
        更新 Cookie
      </Button>
    </Notice>
  );

  return (
    <div className="relative flex flex-1 flex-col">
      {frameState === 'loading' && (
        <div className="absolute inset-0 grid place-items-center">
          <div className="flex flex-col items-center gap-3">
            <Waiting label="正在打开…" />
            {slow && <p className="cb-muted text-sm">LDOH 响应很慢</p>}
          </div>
        </div>
      )}
      {session.data && (
        <iframe
          src="/monitor-proxy/ldoh/"
          title="LDOH 可用性监控"
          className={cn('w-full flex-1 border-0 bg-white transition-opacity duration-300', frameState === 'loading' && 'opacity-0')}
          onError={() => setFrameState('unavailable')}
          onLoad={(event) => {
            const body = event.currentTarget.contentDocument?.body.textContent ?? '';
            setFrameState(/Missing or invalid monitor session|LDOH cookie not configured/.test(body) ? 'unavailable' : 'loaded');
          }}
        />
      )}
    </div>
  );
}
