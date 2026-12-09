import { useState, type FormEvent } from 'react';
import { Languages, LogIn, RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { PiMascot } from '@/components/shared/PiMascot';
import { useI18n } from '../../../i18n';
import type { useAdminSession } from './useAdminSession';

export function AuthScreen({
  auth,
}: {
  auth: ReturnType<typeof useAdminSession>;
}) {
  const [token, setToken] = useState('');
  const { t, language, toggleLanguage } = useI18n();
  const bootstrapping = auth.status !== 'login';
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (await auth.login(token)) setToken('');
  };

  return (
    <main className="cb cb-shell-bg flex min-h-svh items-center justify-center p-4 text-[var(--cb-text)]">
      <section
        aria-label={t('管理员登录')}
        className="w-full max-w-md rounded-[28px] border border-[var(--cb-line)] bg-[var(--cb-surface)] p-7 shadow-[var(--cb-shadow)] sm:p-9"
      >
        <div className="mb-7 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <PiMascot
              state={
                auth.submitting || auth.status === 'checking'
                  ? 'working'
                  : 'idle'
              }
              size={48}
              follow
            />
            <div>
              <p className="text-xl font-semibold tracking-tight">Metapi</p>
              <p className="text-xs text-[var(--cb-muted)]">
                {t('AI 网关管理工作台')}
              </p>
            </div>
          </div>
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={toggleLanguage}
            aria-label={language === 'zh' ? 'Switch to English' : '切换到中文'}
          >
            <Languages />
          </Button>
        </div>
        <h1 className="text-lg font-semibold">
          {t(bootstrapping ? '正在验证管理员会话' : '管理员登录')}
        </h1>
        <p className="mt-2 text-sm leading-relaxed text-[var(--cb-muted)]">
          {t(
            bootstrapping
              ? '验证通过后打开工作区。'
              : '输入管理员令牌，连接当前 Metapi 服务。',
          )}
        </p>
        {auth.error && (
          <p
            role="alert"
            className="mt-5 rounded-xl border border-destructive/30 bg-destructive/5 p-3 text-sm text-destructive"
          >
            {t(auth.error)}
          </p>
        )}
        {bootstrapping ? (
          <div className="mt-6 space-y-3">
            {auth.status === 'checking' ? (
              <p role="status" className="text-sm text-[var(--cb-muted)]">
                {t('正在连接服务器…')}
              </p>
            ) : (
              <Button className="w-full" onClick={auth.retry}>
                <RefreshCw />
                {t('重试')}
              </Button>
            )}
            <Button variant="ghost" className="w-full" onClick={auth.logout}>
              {t('使用其他令牌登录')}
            </Button>
          </div>
        ) : (
          <form
            onSubmit={(event) => {
              void submit(event);
            }}
            className="mt-6 space-y-4"
          >
            <div className="space-y-2">
              <label htmlFor="admin-token" className="text-sm font-medium">
                {t('管理员令牌')}
              </label>
              <Input
                id="admin-token"
                name="admin-token"
                type="password"
                autoComplete="current-password"
                autoFocus
                value={token}
                onChange={(event) => {
                  auth.cancelLogin();
                  setToken(event.target.value);
                }}
                aria-invalid={!!auth.error}
              />
            </div>
            <Button
              type="submit"
              className="w-full"
              disabled={auth.submitting || !token.trim()}
              aria-busy={auth.submitting}
            >
              <LogIn />
              {t(auth.submitting ? '正在验证…' : '登录')}
            </Button>
          </form>
        )}
      </section>
    </main>
  );
}
