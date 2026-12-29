import { useEffect, useRef, useState } from 'react';
import { ExternalLink, KeyRound, LogOut, RotateCw } from 'lucide-react';
import { api } from '../../../api';
import { getAuthSession } from '../../../authSession';
import { isAbortError } from '../../../components/useAsyncResource';
import { invalidateDomains, useDomainResource } from '@/app/domainResources';
import { PageHeading } from '@/components/shared/ManagementUi';
import { SecretCapsule } from '@/components/shared/PiCapsule';
import { RowMenu } from '@/components/shared/RowMenu';
import { Button } from '@/components/ui/button';
import { toast } from '@/components/ui/toast';
import { ResourceFeedback } from './management/ResourceFeedback';
import { LdohFrame } from './monitors/LdohFrame';

const CHECK_URL = 'https://check.linux.do/';
const LDOH_URL = 'https://ldoh.105117.xyz/';
const LDOH_LOGIN_URL = `${LDOH_URL}api/oauth/initiate?returnTo=%2F`;

export default function MonitorsPage() {
  const config = useDomainResource(['monitors'], (signal) => api.monitor.settings({ signal }));
  const [revision, setRevision] = useState(0);
  const [updating, setUpdating] = useState(false);
  const [cookie, setCookie] = useState('');
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | Error>('');
  const mutation = useRef<AbortController | null>(null);
  const configured = config.data?.ldohCookieConfigured === true;

  useEffect(() => () => mutation.current?.abort(), []);

  const saveCookie = async (value: string | null) => {
    if (mutation.current) return;
    const controller = new AbortController();
    mutation.current = controller;
    const session = getAuthSession();
    setSaving(true);
    setSaveError('');
    try {
      const result = await api.monitor.save({ ldohCookie: value }, { signal: controller.signal });
      if (result.ldohCookieConfigured !== !!value) throw new Error('保存 Cookie 失败');
      setCookie('');
      invalidateDomains(['monitors'], session);
      await config.reload({ silent: true, dedupe: true });
      if (controller.signal.aborted || session.signal.aborted) return;
      setRevision((previous) => previous + 1);
      setUpdating(false);
      toast.success(value ? 'LDOH Cookie 已保存' : 'LDOH Cookie 已清空');
    } catch (error) {
      if (controller.signal.aborted || session.signal.aborted || isAbortError(error)) return;
      const failure = error instanceof Error ? error : '保存 Cookie 失败';
      if (value === null) toast.error(failure);
      else setSaveError(failure);
    } finally {
      mutation.current = null;
      if (!controller.signal.aborted) setSaving(false);
    }
  };

  return (
    <div className="flex min-h-[calc(100svh-9rem)] flex-col gap-6">
      <PageHeading
        title="可用性监控"
        action={
          <>
            {config.data && !configured && (
              <Button size="sm" variant="secondary" asChild>
                <a href={LDOH_URL} target="_blank" rel="noopener noreferrer" translate="no">
                  LDOH
                  <ExternalLink />
                </a>
              </Button>
            )}
            {/* check.linux.do 不允许嵌入，只能在新窗口查看。 */}
            <Button size="sm" variant="secondary" asChild>
              <a href={CHECK_URL} target="_blank" rel="noopener noreferrer" translate="no">
                check.linux.do
                <ExternalLink />
              </a>
            </Button>
          </>
        }
      />
      <ResourceFeedback loading={config.loading} error={config.error} retry={() => void config.reload()} />
      {config.data && (!configured || updating) && (
        <div className="flex flex-1 items-center justify-center">
          <SecretCapsule
            label="LDOH 的 ld_auth_session"
            placeholder={(updating && config.data.ldohCookieMasked) || '粘贴 ld_auth_session'}
            value={cookie}
            onChange={(value) => {
              setSaveError('');
              setCookie(value);
            }}
            onSubmit={() => void saveCookie(cookie.trim())}
            submitLabel="保存"
            busyLabel="正在保存…"
            busy={saving}
            error={saveError}
          >
            <p className="cb-muted">
              <a
                href={LDOH_LOGIN_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="font-semibold text-[var(--cb-text)] underline underline-offset-4"
              >
                登录 LDOH
              </a>
              ，再从浏览器的 Cookie 里复制过来
            </p>
            {updating && (
              <Button
                size="sm"
                variant="ghost"
                disabled={saving}
                onClick={() => {
                  setUpdating(false);
                  setCookie('');
                  setSaveError('');
                }}
              >
                取消
              </Button>
            )}
          </SecretCapsule>
        </div>
      )}
      {configured && !updating && (
        <section aria-label="LDOH" className="cb-pane flex min-h-96 flex-1 flex-col overflow-hidden">
          <header className="flex h-13 shrink-0 items-center gap-0.5 border-b border-[var(--cb-line)] pr-2.5 pl-5">
            <h2 translate="no" className="min-w-0 flex-1 truncate text-sm font-semibold">
              LDOH
            </h2>
            <Button
              size="icon-xs"
              variant="ghost"
              aria-label="刷新"
              title="刷新"
              onClick={() => setRevision((previous) => previous + 1)}
            >
              <RotateCw />
            </Button>
            <Button size="icon-xs" variant="ghost" asChild>
              <a href={LDOH_URL} target="_blank" rel="noopener noreferrer" aria-label="在新窗口打开" title="在新窗口打开">
                <ExternalLink />
              </a>
            </Button>
            <RowMenu
              name="LDOH"
              items={[
                {
                  label: '用保存的登录打开',
                  icon: <ExternalLink />,
                  onSelect: () => window.open('/monitor-proxy/ldoh/', '_blank', 'noopener'),
                },
                { label: '更新 Cookie', icon: <KeyRound />, disabled: saving, onSelect: () => setUpdating(true) },
                {
                  label: '清除登录',
                  icon: <LogOut />,
                  disabled: saving,
                  onSelect: () => void saveCookie(null),
                  confirm: {
                    title: '清除 LDOH 登录？',
                    description: '清除后要重新填写 Cookie 才能在这里查看。',
                    confirmLabel: '确认清除',
                  },
                },
              ]}
            />
          </header>
          {!saving && (
            <LdohFrame
              key={revision}
              onReload={() => setRevision((previous) => previous + 1)}
              onUpdateCookie={() => setUpdating(true)}
            />
          )}
        </section>
      )}
    </div>
  );
}
