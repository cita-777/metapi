import { useState } from 'react';
import { Languages, RotateCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Waiting } from '@/components/shared/Lamps';
import { ErrorText } from '@/components/shared/ErrorText';
import { PiCapsule, SecretCapsule } from '@/components/shared/PiCapsule';
import { SITE_DOCS_URL } from '../../../docsLink';
import { useI18n } from '../../../i18n';
import type { useAdminSession } from './useAdminSession';

const QUIET_LINK =
  'cb-muted cursor-pointer rounded-md font-medium underline-offset-4 outline-none hover:text-[var(--cb-text)] hover:underline focus-visible:ring-2 focus-visible:ring-ring';

export function AuthScreen({ auth }: { auth: ReturnType<typeof useAdminSession> }) {
  const [token, setToken] = useState('');
  const { t, language, toggleLanguage } = useI18n();
  const submit = async () => {
    if (await auth.login(token)) setToken('');
  };

  return (
    <main className="cb cb-shell-bg flex min-h-svh flex-col text-[var(--cb-text)]">
      <header className="flex h-18 items-center justify-between pr-4 pl-6">
        <h1 translate="no" className="text-lg font-semibold tracking-[-0.02em]">
          Metapi
        </h1>
        <Button
          variant="ghost"
          size="icon-sm"
          onClick={toggleLanguage}
          aria-label={language === 'zh' ? 'Switch to English' : '切换到中文'}
        >
          <Languages />
        </Button>
      </header>
      <section
        aria-label={t('管理员登录')}
        className="flex flex-1 flex-col items-center justify-center px-5 pb-[10svh]"
      >
        {auth.status === 'login' ? (
          <SecretCapsule
            id="admin-token"
            name="admin-token"
            label={t('管理员令牌')}
            placeholder={`${t('管理员令牌')} AUTH_TOKEN`}
            autoComplete="current-password"
            autoFocus
            value={token}
            onChange={(value) => {
              auth.cancelLogin();
              setToken(value);
            }}
            onSubmit={() => void submit()}
            submitLabel={t('登录')}
            busyLabel={t('正在验证…')}
            busy={auth.submitting}
            editableWhileBusy
            error={auth.error}
          >
            <a
              className={QUIET_LINK}
              href={`${SITE_DOCS_URL}${language === 'zh' ? '/zh' : ''}/faq#${encodeURIComponent('q-登录失败-提示令牌无效')}`}
              target="_blank"
              rel="noreferrer"
            >
              {t('找不到令牌？')}
            </a>
          </SecretCapsule>
        ) : auth.status === 'error' ? (
          <PiCapsule
            state="error"
            className="pl-7"
            below={
              <button type="button" className={QUIET_LINK} onClick={auth.logout}>
                {t('使用其他令牌登录')}
              </button>
            }
          >
            <p role="alert" className="min-w-0 flex-1 py-2 text-sm font-medium">
              <ErrorText error={auth.error ?? '无法连接到服务器'} expandable />
            </p>
            <Button size="icon" className="size-13" aria-label={t('重试')} title={t('重试')} onClick={auth.retry}>
              <RotateCw className="size-5" />
            </Button>
          </PiCapsule>
        ) : (
          // 通常一瞬间就验证完，等得久了才显示，免得每次打开页面都闪一下。
          <div className="flex w-full animate-in justify-center delay-400 duration-300 fill-mode-backwards fade-in">
            <PiCapsule state="working" className="justify-center">
              <Waiting label={t('正在连接服务器…')} />
            </PiCapsule>
          </div>
        )}
      </section>
    </main>
  );
}
