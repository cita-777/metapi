import { useEffect, useRef, useState } from 'react';
import { ExternalLink, RotateCw } from 'lucide-react';
import { api } from '../../../api';
import { getAuthSession } from '../../../authSession';
import { invalidateDomains, useDomainResource } from '@/app/domainResources';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/controls';
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  ConfirmationPopover,
  ConfirmationPopoverTrigger,
  ConfirmationPopoverContent,
} from '@/components/ui/overlays';
import { toast } from '@/components/ui/toast';
import { Field, PageHeading, Section } from '@/components/shared/ManagementUi';

const MONITORS = {
  linuxdo: { name: 'check.linux.do', url: 'https://check.linux.do/' },
  ldoh: { name: 'LDOH', url: 'https://ldoh.105117.xyz/' },
};

function MonitorFrame({ url, proxy }: { url: string; proxy: boolean }) {
  const session = useDomainResource([], (signal) => api.initMonitorSession({ signal }), { enabled: proxy });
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
    if (proxy && !session.data) return;
    const timer = window.setTimeout(() => setSlow(true), 8000);
    return () => window.clearTimeout(timer);
  }, [proxy, session.data]);

  if (proxy && (session.error || expired)) {
    return (
      <div role="alert" className="cb-pane space-y-3 p-6 text-sm">
        <p>{expired ? '监控会话已过期，请重新授权。' : session.error?.message}</p>
        <Button variant="secondary" disabled={session.loading || session.refreshing} onClick={() => void session.reload()}>重新授权</Button>
      </div>
    );
  }

  if (proxy && !session.data) {
    return <p role="status" className="cb-muted py-12 text-center text-sm">正在建立监控会话…</p>;
  }

  return (
    <div className="cb-pane overflow-hidden">
      {(frameState === 'unavailable' || (slow && frameState === 'loading')) && (
        <p role="status" className="cb-muted border-b border-[var(--cb-line)] px-5 py-4 text-sm">
          {proxy
            ? '代理页面未就绪。请刷新页面重新授权；若 Cookie 已过期，请重新登录 LDOH 并保存 Cookie。'
            : '状态页尚未就绪，或不支持内嵌。可在新窗口打开。'}
        </p>
      )}
      <iframe
        src={proxy ? '/monitor-proxy/ldoh/' : url}
        title={proxy ? 'LDOH 代理监控' : 'LDOH 可用性监控'}
        className="h-[70vh] min-h-96 w-full border-0 bg-white"
        onError={() => setFrameState('unavailable')}
        onLoad={(event) => {
          if (!proxy) {
            setFrameState('loaded');
            return;
          }
          const body = event.currentTarget.contentDocument?.body.textContent ?? '';
          setFrameState(/Missing or invalid monitor session|LDOH cookie not configured/.test(body) ? 'unavailable' : 'loaded');
        }}
      />
    </div>
  );
}

export default function MonitorsPage() {
  const config = useDomainResource(['monitors'], (signal) => api.getMonitorConfig({ signal }));
  const [active, setActive] = useState<keyof typeof MONITORS>('linuxdo');
  const [revision, setRevision] = useState(0);
  const [cookie, setCookie] = useState('');
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');
  const mutation = useRef<AbortController | null>(null);
  const monitor = MONITORS[active];
  const proxy = active === 'ldoh' && config.data?.ldohCookieConfigured === true;

  useEffect(() => () => mutation.current?.abort(), []);

  const saveCookie = async (value: string | null) => {
    if (mutation.current) return;
    const controller = new AbortController();
    mutation.current = controller;
    const session = getAuthSession();
    setSaving(true);
    setSaveError('');
    try {
      const result = await api.updateMonitorConfig({ ldohCookie: value }, { signal: controller.signal });
      if (!result.success) throw new Error(result.message);
      setCookie('');
      invalidateDomains(['monitors'], session);
      await config.reload({ silent: true, dedupe: true });
      if (controller.signal.aborted || session.signal.aborted) return;
      setRevision((previous) => previous + 1);
      toast.success(result.message);
    } catch (error) {
      if (controller.signal.aborted || session.signal.aborted) return;
      setSaveError(error instanceof Error ? error.message : '保存 Cookie 失败');
    } finally {
      mutation.current = null;
      if (!controller.signal.aborted) setSaving(false);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeading
        title="可用性监控"
        description="查看 LinuxDo 与 LDOH 状态页。"
        action={
          <>
            <Button size="sm" variant="secondary" onClick={() => setRevision((previous) => previous + 1)}>
              <RotateCw />刷新页面
            </Button>
            <Button size="sm" asChild>
              <a href={monitor.url} target="_blank" rel="noopener noreferrer"><ExternalLink />新窗口打开</a>
            </Button>
          </>
        }
      />
      <Tabs value={active} onValueChange={(value) => setActive(value as keyof typeof MONITORS)}>
        <TabsList aria-label="监控站点">
          <TabsTrigger value="linuxdo">check.linux.do</TabsTrigger>
          <TabsTrigger value="ldoh">LDOH</TabsTrigger>
        </TabsList>
      </Tabs>
      {config.error && (
        <div role="alert" className="cb-pane flex flex-wrap items-center justify-between gap-3 p-4 text-sm">
          <span>{config.error.message}</span>
          <Button variant="secondary" onClick={() => void config.reload()}>重新读取配置</Button>
        </div>
      )}
      {active === 'ldoh' && (
        <Section title="LDOH 授权" description={proxy ? `已保存 Cookie：${config.data?.ldohCookieMasked}` : '登录 LDOH 后保存 ld_auth_session，即可使用代理内嵌。'}>
          <form
            className="space-y-4"
            onSubmit={(event) => {
              event.preventDefault();
              void saveCookie(cookie.trim());
            }}
          >
            <Field label="ld_auth_session">
              <Input
                type="password"
                autoComplete="off"
                value={cookie}
                disabled={saving}
                placeholder="粘贴新的 Cookie 值"
                onChange={(event) => setCookie(event.target.value)}
              />
            </Field>
            {saveError && <p role="alert" className="text-sm text-[var(--cb-down)]">{saveError}</p>}
            <div className="flex flex-wrap gap-2">
              <Button type="submit" disabled={saving || !cookie.trim()}>{saving ? '保存中…' : '保存 Cookie'}</Button>
              <Button asChild variant="secondary">
                <a href="https://ldoh.105117.xyz/api/oauth/initiate?returnTo=%2F" target="_blank" rel="noopener noreferrer">授权登录</a>
              </Button>
              {proxy && (
                <ConfirmationPopover>
                  <ConfirmationPopoverTrigger asChild>
                    <Button type="button" variant="ghost" disabled={saving}>清除 Cookie</Button>
                  </ConfirmationPopoverTrigger>
                  <ConfirmationPopoverContent
                    title="清除 LDOH Cookie？"
                    description="清除后停止代理内嵌，仍可在新窗口查看状态页。"
                    confirmLabel="确认清除"
                    cancelLabel="取消"
                    onConfirm={() => void saveCookie(null)}
                  />
                </ConfirmationPopover>
              )}
            </div>
          </form>
        </Section>
      )}
      {active === 'linuxdo' && (
        <Section title="check.linux.do" description="该状态页限制内嵌，请在新窗口查看。">
          <Button asChild className="w-fit">
            <a href={monitor.url} target="_blank" rel="noopener noreferrer"><ExternalLink />查看状态页</a>
          </Button>
        </Section>
      )}
      {!saving && active === 'ldoh' && config.data && (
        <MonitorFrame key={`${active}:${proxy}:${revision}`} url={monitor.url} proxy={proxy} />
      )}
    </div>
  );
}
