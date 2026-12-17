import React, { Suspense, lazy, useState, useEffect, useRef } from 'react';
import { copyText } from './clipboard.js';
import { Routes, Route, NavLink, Navigate, useLocation } from 'react-router-dom';
import { ToastProvider, useToast } from './components/Toast.js';
import SearchModal from './components/SearchModal.js';
import NotificationPanel from './components/NotificationPanel.js';
import TooltipLayer from './components/TooltipLayer.js';
import { api } from './api.js';
import { clearAuthSession, hasValidAuthSession, persistAuthSession } from './authSession.js';
import {
  FIRST_USE_DOC_REMINDER_KEY,
  LEGACY_THEME_STORAGE_KEY,
  THEME_MODE_STORAGE_KEY,
  USER_PROFILE_STORAGE_KEY,
} from './appLocalState.js';
import { I18nProvider, useI18n, useI18nOptional, tr, translateText, type Language } from './i18n.js';
import { resolveLoginErrorMessage } from './loginError.js';
import { SITE_DOCS_URL, SITE_GITHUB_URL } from './docsLink.js';
import { useAnimatedVisibility } from './components/useAnimatedVisibility.js';
import { useIsMobile } from './components/useIsMobile.js';
import { MobileDrawer } from './components/MobileDrawer.js';
import CenteredModal from './components/CenteredModal.js';
// Stored default profile name: compared against, never translated.
const DEFAULT_PROFILE_NAME = '管理员';
const Dashboard = lazy(() => import('./pages/Dashboard.js'));
const Sites = lazy(() => import('./pages/Sites.js'));
const SiteDetail = lazy(() => import('./pages/SiteDetail.js'));
const CheckinLog = lazy(() => import('./pages/CheckinLog.js'));
const TokenRoutes = lazy(() => import('./pages/TokenRoutes.js'));
const ProxyLogs = lazy(() => import('./pages/ProxyLogs.js'));
const ProbeLogs = lazy(() => import('./pages/ProbeLogs.js'));
const Redaction = lazy(() => import('./pages/Redaction.js'));
const Settings = lazy(() => import('./pages/Settings.js'));
const DownstreamKeys = lazy(() => import('./pages/DownstreamKeys.js'));
const ImportExport = lazy(() => import('./pages/ImportExport.js'));
const NotificationSettings = lazy(() => import('./pages/NotificationSettings.js'));
const ProgramLogs = lazy(() => import('./pages/ProgramLogs.js'));
const Models = lazy(() => import('./pages/Models.js'));
const About = lazy(() => import('./pages/About.js'));
const ModelTester = lazy(() => import('./pages/ModelTester.js'));

const SiteAnnouncements = lazy(() => import('./pages/SiteAnnouncements.js'));

type ThemeMode = 'system' | 'light' | 'dark';

type UserProfile = {
  name: string;
};

function resolveStoredThemeMode(): ThemeMode {
  const saved = localStorage.getItem(THEME_MODE_STORAGE_KEY);
  if (saved === 'system' || saved === 'light' || saved === 'dark') return saved;
  const legacy = localStorage.getItem(LEGACY_THEME_STORAGE_KEY);
  if (legacy === 'light' || legacy === 'dark') return legacy;
  return 'system';
}

const AVATAR_PALETTE = [
  '#359792', '#3396a0', '#3994a9', '#4790b3', '#6088bc',
  '#6f86bd', '#887fb8', '#9c7aae', '#3a9aa6', '#2f8f97',
];

function hashString(input: string): number {
  let hash = 0;
  for (let i = 0; i < input.length; i += 1) {
    hash = (hash << 5) - hash + input.charCodeAt(i);
    hash |= 0;
  }
  return Math.abs(hash);
}

function avatarColorFor(seed: string): string {
  const palette = AVATAR_PALETTE;
  return palette[hashString(seed || 'default') % palette.length];
}

function avatarInitialFor(name: string, language: Language): string {
  const trimmed = (name || '').trim();
  if (!trimmed) return translateText('管理员', language).slice(0, 1).toUpperCase();
  // The stored default profile name is Chinese; show the initial of its translation.
  if (trimmed === '管理员') return translateText(trimmed, language).slice(0, 1).toUpperCase();
  return Array.from(trimmed)[0].toUpperCase();
}

function resolveStoredProfile(): UserProfile {
  try {
    const raw = localStorage.getItem(USER_PROFILE_STORAGE_KEY);
    if (!raw) return { name: tr('管理员') };
    const parsed = JSON.parse(raw) as Partial<UserProfile> & { avatar?: string };
    const name = typeof parsed?.name === 'string' ? parsed.name.trim() : '';
    return { name: name || tr('管理员') };
  } catch {
    return { name: tr('管理员') };
  }
}

export function Login({ onLogin, t }: { onLogin: (token: string) => void; t: (text: string) => string }) {
  const [token, setToken] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [bootstrapToken, setBootstrapToken] = useState<string | null>(null);
  const capabilityRows = [
    {
      title: t('统一代理网关'),
      description: t('一个 Key、一个入口，兼容 OpenAI / Claude 下游格式'),
    },
    {
      title: t('自动模型发现'),
      description: t('上游新增模型自动出现在模型列表，零配置路由生成'),
    },
    {
      title: t('智能路由引擎'),
      description: t('按成本、延迟、成功率自动选择最优通道，故障自动转移'),
    },
  ];

  useEffect(() => {
    // Desktop first-run: the backend synthesized a random admin token and
    // exposes it via /api/settings/auth/info as bootstrapToken. Show it on the
    // login screen so the user can sign in once and then change it.
    let cancelled = false;
    fetch('/api/settings/auth/info')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!cancelled && data && typeof data.bootstrapToken === 'string' && data.bootstrapToken) {
          setBootstrapToken(data.bootstrapToken);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  const handleLogin = async () => {
    if (!token) return;
    setLoading(true);
    setError('');
    try {
      const res = await fetch('/api/settings/auth/verify', {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.ok) {
        onLogin(token);
      } else {
        let reason = '';
        try {
          const text = await res.text();
          if (text) {
            try {
              const parsed = JSON.parse(text) as { message?: unknown; error?: unknown };
              if (typeof parsed.message === 'string') reason = parsed.message;
              else if (typeof parsed.error === 'string') reason = parsed.error;
              else reason = text;
            } catch {
              reason = text;
            }
          }
        } catch { }
        setError(t(resolveLoginErrorMessage(res.status, reason)));
        setLoading(false);
      }
    } catch {
      setError(t('无法连接到服务器'));
      setLoading(false);
    }
  };

  return (
    <div className="login-shell">
      <div className="login-surface animate-scale-in">
        <section className="login-brand-panel login-brand-panel-light">
          <div className="login-brand-header">
            <div className="brand-mark-frame brand-mark-frame-hero">
              <div className="brand-mark-canvas">
                <img src="/logo.svg" alt="Metapi" className="login-brand-logo" />
              </div>
            </div>
            <div className="login-brand-summary">
              <div className="login-brand-name">Metapi</div>
              <div className="login-brand-kicker">{t('中转站的中转站')}</div>
            </div>
          </div>
          <div className="login-brand-copy-block">
            <p className="login-brand-copy">
              {t('把分散的 New API / One API 等站点聚合成统一网关，自动发现模型、智能路由、成本更优。')}
            </p>
          </div>
          <div className="login-compat-line">{t('兼容 New API / One API / Sub2API')}</div>
          <div className="login-capability-list">
            {capabilityRows.map((feature, index) => (
              <div key={feature.title} className="login-capability-row">
                <div className="login-capability-index">{String(index + 1).padStart(2, '0')}</div>
                <div className="login-capability-content">
                  <div className="login-capability-title">{feature.title}</div>
                  <p className="login-capability-desc">{feature.description}</p>
                </div>
              </div>
            ))}
          </div>
          <div className="login-brand-footer">
            <a
              href={SITE_GITHUB_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="login-icon-link"
              aria-label="GitHub"
              title="GitHub"
            >
              <svg viewBox="0 0 24 24" aria-hidden="true" className="login-icon-link-svg">
                <path
                  fill="currentColor"
                  d="M12 2C6.48 2 2 6.59 2 12.25c0 4.53 2.87 8.38 6.84 9.73.5.1.68-.22.68-.49 0-.24-.01-1.04-.01-1.88-2.78.62-3.37-1.22-3.37-1.22-.45-1.2-1.11-1.52-1.11-1.52-.91-.64.07-.63.07-.63 1 .07 1.53 1.06 1.53 1.06.9 1.57 2.35 1.12 2.92.85.09-.67.35-1.12.64-1.38-2.22-.26-4.55-1.15-4.55-5.13 0-1.13.39-2.05 1.03-2.77-.1-.26-.45-1.31.1-2.73 0 0 .84-.28 2.75 1.06A9.3 9.3 0 0 1 12 6.91c.85 0 1.71.12 2.51.35 1.91-1.34 2.75-1.06 2.75-1.06.55 1.42.2 2.47.1 2.73.64.72 1.03 1.64 1.03 2.77 0 3.99-2.34 4.86-4.57 5.12.36.33.68.97.68 1.96 0 1.42-.01 2.56-.01 2.91 0 .27.18.59.69.49A10.27 10.27 0 0 0 22 12.25C22 6.59 17.52 2 12 2Z"
                />
              </svg>
            </a>
            <a
              href={SITE_DOCS_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="login-doc-link"
            >
              {t('部署文档')}
            </a>
          </div>
        </section>

        <section className="login-auth-stage">
          <div className="login-auth-panel">
            <div className="login-auth-eyebrow">{t('管理员入口')}</div>
            <h2 className="login-auth-title">{t('登录')}</h2>
            <p className="login-auth-copy">{t('请输入管理员令牌后继续。')}</p>
            {bootstrapToken && (
              <div className="alert alert-info login-bootstrap-hint" style={{ marginBottom: 12 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <strong>{t('首次登录密码')}</strong>
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() => {
                      copyText(bootstrapToken).catch(() => {});
                    }}
                  >
                    {t('复制')}
                  </button>
                </div>
                <div
                  className="login-bootstrap-token"
                  style={{ fontFamily: 'monospace', wordBreak: 'break-all', marginTop: 6, userSelect: 'all' }}
                >
                  {bootstrapToken}
                </div>
                <div className="login-bootstrap-note" style={{ marginTop: 6, opacity: 0.75, fontSize: 12 }}>
                  {t('登录后请在「设置」中修改管理员令牌，修改后此提示将不再显示。')}
                </div>
              </div>
            )}
            <label className="login-auth-label" htmlFor="admin-token-input">{t('管理员令牌')}</label>
            <input
              id="admin-token-input"
              type="password"
              placeholder={t('管理员令牌')}
              value={token}
              onChange={(e) => {
                setToken(e.target.value);
                setError('');
              }}
              onKeyDown={(e) => e.key === 'Enter' && handleLogin()}
              className="login-auth-input"
            />
            {error && (
              <div className="alert alert-error animate-shake" style={{ marginBottom: 12 }}>
                {error}
              </div>
            )}
            <button
              onClick={handleLogin}
              disabled={loading || !token}
              className="btn btn-primary login-auth-submit"
            >
              {loading ? <><span className="spinner spinner-sm" style={{ borderTopColor: 'white', borderColor: 'rgba(255,255,255,0.3)' }} />{t('验证中...')}</> : t('登录')}
            </button>
            <div className="login-auth-note">{t('仅校验本地服务访问权限，不会把令牌发送到第三方。')}</div>
            <div className="login-auth-footer">
              <span>{t('管理员登录后继续。')}</span>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}

function UserProfileModal({
  open,
  profile,
  onClose,
  onSave,
  t,
}: {
  open: boolean;
  profile: UserProfile;
  onClose: () => void;
  onSave: (nextProfile: UserProfile) => void;
  t: (text: string) => string;
}) {
  const language = useI18nOptional()?.language ?? 'zh';
  const [name, setName] = useState(profile.name);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!open) return;
    setName(profile.name);
    setError('');
  }, [open, profile]);

  const inputStyle: React.CSSProperties = {
    width: '100%',
    padding: '10px 14px',
    border: '1px solid var(--color-border)',
    borderRadius: 'var(--radius-sm)',
    fontSize: 13,
    outline: 'none',
    background: 'var(--color-bg-inset)',
    color: 'var(--color-text-primary)',
  };

  const handleSubmit = () => {
    const normalizedName = name.trim();
    if (!normalizedName) {
      setError(t('用户名不能为空'));
      return;
    }
    if (Array.from(normalizedName).length > 24) {
      setError(t('用户名最多 24 个字符'));
      return;
    }
    onSave({ name: normalizedName });
  };

  return (
    <CenteredModal
      open={open}
      onClose={onClose}
      title={t('个人信息')}
      maxWidth={440}
      closeOnBackdrop
      closeOnEscape
      bodyStyle={{ display: 'flex', flexDirection: 'column', gap: 12 }}
      footer={(
        <>
          <button onClick={onClose} className="btn btn-ghost">{t('取消')}</button>
          <button onClick={handleSubmit} className="btn btn-primary">{t('保存')}</button>
        </>
      )}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 2 }}>
        <div
          className="topbar-avatar"
          style={{
            width: 40,
            height: 40,
            fontSize: 16,
            fontWeight: 600,
            color: '#fff',
            background: avatarColorFor(name.trim() || tr('管理员')),
            border: 'none',
          }}
        >
          {avatarInitialFor(name, language)}
        </div>
        <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>{t('右上角头像实时预览')}</div>
      </div>

      <div>
        <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{t('用户名')}</div>
        <input
          value={name}
          onChange={(e) => {
            setName(e.target.value);
            setError('');
          }}
          placeholder={t('例如：小王')}
          style={inputStyle}
        />
      </div>

      {error && (
        <div className="alert alert-error">
          {error}
        </div>
      )}
    </CenteredModal>
  );
}

export const sidebarGroups = [
  {
    label: '控制台',
    items: [
      { to: '/', label: '仪表盘', icon: <svg className="sidebar-item-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M4 5a1 1 0 011-1h4a1 1 0 011 1v5a1 1 0 01-1 1H5a1 1 0 01-1-1V5zM14 5a1 1 0 011-1h4a1 1 0 011 1v2a1 1 0 01-1 1h-4a1 1 0 01-1-1V5zM4 15a1 1 0 011-1h4a1 1 0 011 1v4a1 1 0 01-1 1H5a1 1 0 01-1-1v-4zM14 12a1 1 0 011-1h4a1 1 0 011 1v7a1 1 0 01-1 1h-4a1 1 0 01-1-1v-7z" /></svg> },
      { to: '/sites', label: '站点管理', icon: <svg className="sidebar-item-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9m-9 9a9 9 0 019-9" /></svg> },
      { to: '/site-announcements', label: '站点公告', icon: <svg className="sidebar-item-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M7 8h10M7 12h10M7 16h6M5 4h14a2 2 0 012 2v12a2 2 0 01-2 2H5a2 2 0 01-2-2V6a2 2 0 012-2z" /></svg> },
      { to: '/downstream-keys', label: '下游密钥', icon: <svg className="sidebar-item-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="m21 2-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4" /></svg> },
      { to: '/checkin', label: '签到记录', icon: <svg className="sidebar-item-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M8 7V3m8 4V3m-9 8h10M5 21h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z" /></svg> },
    ],
  },
  {
    label: '路由与日志',
    items: [
      { to: '/routes', label: '路由', icon: <svg className="sidebar-item-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M8 7h12m0 0l-4-4m4 4l-4 4m0 6H4m0 0l4 4m-4-4l4-4" /></svg> },
      { to: '/logs', label: '使用日志', icon: <svg className="sidebar-item-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2" /></svg> },
      { to: '/redaction', label: '隐私脱敏', icon: <svg className="sidebar-item-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M12 3l7 3v5c0 5-3.5 8-7 10-3.5-2-7-5-7-10V6l7-3z" /><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M9.5 12l1.8 1.8L15 9.5" /></svg> },
      { to: '/probe-logs', label: '测活日志', icon: <svg className="sidebar-item-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M12 21a9 9 0 1 1 0-18 9 9 0 0 1 0 18zm0-3a6 6 0 1 0 0-12 6 6 0 0 0 0 12zm0-4a2 2 0 1 1 0-4 2 2 0 0 1 0 4z" /></svg> },
      { to: '/events', label: '程序日志', icon: <svg className="sidebar-item-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l4.414 4.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" /></svg> },

    ],
  },
  {
    label: '系统',
    items: [
      { to: '/settings', label: '设置', icon: <svg className="sidebar-item-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.066 2.573c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.573 1.066c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.066-2.573c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" /><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" /></svg> },
      { to: '/backup-restore', label: '备份/恢复', icon: <svg className="sidebar-item-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M7 7h10M7 12h6m-6 5h10M5 3h14a2 2 0 012 2v14a2 2 0 01-2 2H5a2 2 0 01-2-2V5a2 2 0 012-2z" /></svg> },
      { to: '/notify', label: '通知', icon: <svg className="sidebar-item-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M12 19l9 2-9-18-9 18 9-2zm0 0v-8" /></svg> },
    ],
  },
];

const topNavItems = [
  { label: '控制台', to: '/' },
  { label: '模型广场', to: '/models' },
  { label: '模型检测', to: '/model-check' },
  { label: '关于', to: '/about' },
];

function PageTransition({ children }: { children: React.ReactNode }) {
  const location = useLocation();
  return <div key={location.pathname} className="page-enter">{children}</div>;
}

function RouteLoadingFallback() {
  return (
    <div className="animate-fade-in" style={{ padding: 16 }}>
      <div className="skeleton" style={{ width: 220, height: 24, marginBottom: 16 }} />
      <div className="skeleton" style={{ width: '100%', height: 120, borderRadius: 'var(--radius-xl)' }} />
    </div>
  );
}

function LegacyConnectionsRedirect() {
  const location = useLocation();
  const params = new URLSearchParams(location.search);
  const siteId = Number.parseInt(params.get('siteId') || '', 10);
  if (Number.isFinite(siteId) && siteId > 0) {
    return <Navigate to={`/sites/${siteId}${location.search}`} replace />;
  }
  return <Navigate to={`/sites${location.search}`} replace />;
}

function AppShell() {
  const { language, toggleLanguage, t } = useI18n();
  const [authed, setAuthed] = useState(() => hasValidAuthSession(localStorage));
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [showUserMenu, setShowUserMenu] = useState(false);
  const userMenuRef = useRef<HTMLDivElement>(null);
  const [showThemeMenu, setShowThemeMenu] = useState(false);
  const themeMenuRef = useRef<HTMLDivElement>(null);
  const [themeMode, setThemeMode] = useState<ThemeMode>(() => resolveStoredThemeMode());
  const [systemPrefersDark, setSystemPrefersDark] = useState(() => window.matchMedia('(prefers-color-scheme: dark)').matches);
  const [userProfile, setUserProfile] = useState<UserProfile>(() => resolveStoredProfile());
  const [showProfileModal, setShowProfileModal] = useState(false);
  const [showSearch, setShowSearch] = useState(false);
  const [showNotifications, setShowNotifications] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const themeMenuPresence = useAnimatedVisibility(showThemeMenu, 160);
  const userMenuPresence = useAnimatedVisibility(showUserMenu, 160);
  const [unreadCount, setUnreadCount] = useState(0);
  const notifBtnRef = useRef<HTMLButtonElement>(null);
  const latestTaskEventIdRef = useRef(0);
  const toast = useToast();
  const isMobile = useIsMobile();
  const resolvedTheme: 'light' | 'dark' = themeMode === 'system'
    ? (systemPrefersDark ? 'dark' : 'light')
    : themeMode;
  const rawDisplayName = (userProfile.name || '').trim();
  // '管理员' is the stored default name; translate only for display.
  const displayName = rawDisplayName ? (rawDisplayName === DEFAULT_PROFILE_NAME ? t('管理员') : rawDisplayName) : t('管理员');
  const resolvedThemeLabel = resolvedTheme === 'dark' ? t('深色') : t('浅色');
  const avatarColor = avatarColorFor(userProfile.name);
  const avatarInitial = avatarInitialFor(userProfile.name, language);

  useEffect(() => {
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const sync = () => setSystemPrefersDark(media.matches);
    sync();

    if (typeof media.addEventListener === 'function') {
      media.addEventListener('change', sync);
      return () => media.removeEventListener('change', sync);
    }

    media.addListener(sync);
    return () => media.removeListener(sync);
  }, []);

  // Sync the theme attribute DURING render (not in an effect) so components
  // that read data-theme during the same render pass — PillTabBg and
  // SegmentedToggle img fills, chart palettes (getEffectiveTheme) — see the
  // new value immediately. A post-render effect would leave them one render
  // behind (the reported "tab background doesn't adapt on theme switch" bug).
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.setAttribute('data-theme', resolvedTheme);
  }

  useEffect(() => {
    localStorage.setItem(THEME_MODE_STORAGE_KEY, themeMode);
    if (themeMode === 'system') {
      localStorage.removeItem('theme');
    } else {
      localStorage.setItem('theme', themeMode);
    }
  }, [resolvedTheme, themeMode]);

  // Load server-persisted display name on mount and sync into local state.
  useEffect(() => {
    if (!authed) return;
    (async () => {
      try {
        const res = await api.getProfile();
        const serverName = typeof (res as any)?.name === 'string' ? (res as any).name.trim() : '';
        if (serverName) {
          setUserProfile({ name: serverName });
          try { localStorage.setItem(USER_PROFILE_STORAGE_KEY, JSON.stringify({ name: serverName })); } catch { /* ignore */ }
        }
      } catch { /* fall back to localStorage profile */ }
    })();
  }, [authed]);

  useEffect(() => {
    document.documentElement.setAttribute('data-layout', isMobile ? 'mobile' : 'desktop');
  }, [isMobile]);

  useEffect(() => {
    if (!isMobile && drawerOpen) {
      setDrawerOpen(false);
    }
  }, [drawerOpen, isMobile]);

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault();
        setShowSearch(true);
      }
    };
    document.addEventListener('keydown', handler);
    return () => document.removeEventListener('keydown', handler);
  }, []);

  useEffect(() => {
    if (!authed) return;
    let cancelled = false;

    const pollEvents = async () => {
      try {
        const recentEvents = await api.getEvents('limit=30');

        if (cancelled) return;
        const rows = Array.isArray(recentEvents) ? recentEvents : [];
        const unread = rows.filter((r: any) => !r.read).length;
        setUnreadCount(unread);
        const maxId = rows.reduce((acc: number, row: any) => Math.max(acc, Number(row?.id) || 0), 0);

        if (latestTaskEventIdRef.current === 0) {
          latestTaskEventIdRef.current = maxId;
          return;
        }

        const newTaskEvents = rows
          .filter((row: any) => (
            (Number(row?.id) || 0) > latestTaskEventIdRef.current
            && row?.relatedType === 'task'
            && !String(row?.title || '').includes(tr('已开始'))
          ))
          .sort((a: any, b: any) => (a.id || 0) - (b.id || 0))
          .slice(-3);

        for (const event of newTaskEvents) {
          const message = event?.message || event?.title || t('任务状态已更新');
          if (event?.level === 'error') {
            toast.error(message);
          } else if (event?.level === 'warning') {
            toast.info(message);
          } else {
            toast.success(message);
          }
        }

        if (maxId > latestTaskEventIdRef.current) {
          latestTaskEventIdRef.current = maxId;
        }
      } catch {
        // ignore polling errors
      }
    };

    void pollEvents();
    const timer = setInterval(() => { void pollEvents(); }, 15000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [authed, toast]);

  useEffect(() => {
    if (!authed) return;

    const check = () => {
      if (hasValidAuthSession(localStorage)) return;
      setAuthed(false);
      toast.info(t('会话已过期，请重新登录'));
    };

    check();
    const timer = setInterval(check, 60_000);
    return () => clearInterval(timer);
  }, [authed, toast]);

  useEffect(() => {
    if (!authed) return;
    if (localStorage.getItem(FIRST_USE_DOC_REMINDER_KEY)) return;
    localStorage.setItem(FIRST_USE_DOC_REMINDER_KEY, '1');
    toast.info(`${t('首次使用建议先阅读站点文档：')}${SITE_DOCS_URL}`);
  }, [authed, t, toast]);

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (userMenuRef.current && !userMenuRef.current.contains(e.target as Node)) {
        setShowUserMenu(false);
      }
      if (themeMenuRef.current && !themeMenuRef.current.contains(e.target as Node)) {
        setShowThemeMenu(false);
      }
    };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, []);

  const handleSelectThemeMode = (nextMode: ThemeMode) => {
    setThemeMode(nextMode);
    setShowThemeMenu(false);
  };

  const handleSaveProfile = async (nextProfile: UserProfile) => {
    const normalized = {
      name: nextProfile.name.trim() || t('管理员'),
    };
    setUserProfile(normalized);
    try { localStorage.setItem(USER_PROFILE_STORAGE_KEY, JSON.stringify(normalized)); } catch { /* ignore */ }
    try {
      await api.updateProfile({ name: normalized.name });
      setShowProfileModal(false);
      toast.success(t('个人信息已保存'));
    } catch {
      toast.error(t('个人信息保存失败'));
    }
  };

  if (!authed) {
    return <Login t={t} onLogin={(token) => {
      persistAuthSession(localStorage, token);
      setAuthed(true);
    }} />;
  }

  return (
    <>
      <header className="topbar">
        {isMobile && (
          <button
            className="topbar-icon-btn"
            aria-label={t('打开导航')}
            onClick={() => setDrawerOpen(true)}
            type="button"
          >
            <svg width="18" height="18" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 6h16M4 12h16M4 18h16" />
            </svg>
          </button>
        )}
        <div className="topbar-logo">
          <img src="/logo.svg" alt="Metapi" style={{ width: 28, height: 28, borderRadius: 'var(--radius-sm)' }} />
          <span className="topbar-logo-text">Metapi</span>
        </div>
        <nav className="topbar-nav">
          {topNavItems.map((item) => (
            <NavLink key={item.to} to={item.to} end className={({ isActive }) => `topbar-nav-item ${isActive ? 'active' : ''}`}>
              {t(item.label)}
            </NavLink>
          ))}
        </nav>
        <div className="topbar-right">
          <button
            className="topbar-icon-btn"
            aria-label={language === 'zh' ? 'Switch to English' : tr('切换到中文')}
            onClick={toggleLanguage}
            style={{ minWidth: 36, fontSize: 12, fontWeight: 700 }}
          >
            {language === 'zh' ? 'EN' : tr('中')}
          </button>
          <button className="topbar-search-trigger" aria-label={t('搜索 (Ctrl+K)')} onClick={() => setShowSearch(true)}>
            <svg width="18" height="18" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" /></svg>
            <span className="topbar-search-label">{t('搜索')}</span>
            <kbd className="topbar-search-kbd">Ctrl K</kbd>
          </button>
          <div style={{ position: 'relative' }}>
            <button ref={notifBtnRef} className="topbar-icon-btn" aria-label={t('通知')} onClick={() => setShowNotifications(!showNotifications)}>
              <svg width="18" height="18" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9" /></svg>
              {unreadCount > 0 && (
                <span className="topbar-badge">
                  {unreadCount > 99 ? '99+' : unreadCount}
                </span>
              )}
            </button>
            <NotificationPanel open={showNotifications} onClose={() => setShowNotifications(false)} anchorRef={notifBtnRef} onUnreadCountChange={setUnreadCount} />
          </div>
          <div ref={themeMenuRef} style={{ position: 'relative' }}>
            <button
              className="topbar-icon-btn"
              aria-label={themeMode === 'system'
                ? `${t('跟随系统')} (${resolvedThemeLabel})`
                : (themeMode === 'light' ? t('浅色模式') : t('深色模式'))}
              onClick={() => {
                setShowThemeMenu((prev) => !prev);
                setShowUserMenu(false);
              }}
            >
              {themeMode === 'system' ? (
                <svg width="18" height="18" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 5h16v10H4V5zm6 12h4m-7 2h10" /></svg>
              ) : themeMode === 'light' ? (
                <svg width="18" height="18" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 3v1m0 16v1m9-9h-1M4 12H3m15.364 6.364l-.707-.707M6.343 6.343l-.707-.707m12.728 0l-.707.707M6.343 17.657l-.707.707M16 12a4 4 0 11-8 0 4 4 0 018 0z" /></svg>
              ) : (
                <svg width="18" height="18" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M20.354 15.354A9 9 0 018.646 3.646 9.003 9.003 0 0012 21a9.003 9.003 0 008.354-5.646z" /></svg>
              )}
            </button>
            {themeMenuPresence.shouldRender && (
              <div className={`user-dropdown ${themeMenuPresence.isVisible ? '' : 'is-closing'}`.trim()} style={{ right: 0, left: 'auto', minWidth: 168 }}>
                <button
                  className="user-dropdown-item"
                  onClick={() => handleSelectThemeMode('system')}
                  style={themeMode === 'system' ? { background: 'var(--color-selection-bg)', color: 'var(--color-primary)' } : undefined}
                >
                  {t('跟随系统')}（{resolvedThemeLabel}）
                </button>
                <button
                  className="user-dropdown-item"
                  onClick={() => handleSelectThemeMode('light')}
                  style={themeMode === 'light' ? { background: 'var(--color-selection-bg)', color: 'var(--color-primary)' } : undefined}
                >
                  {t('浅色模式')}
                </button>
                <button
                  className="user-dropdown-item"
                  onClick={() => handleSelectThemeMode('dark')}
                  style={themeMode === 'dark' ? { background: 'var(--color-selection-bg)', color: 'var(--color-primary)' } : undefined}
                >
                  {t('深色模式')}
                </button>
              </div>
            )}
          </div>
          <div ref={userMenuRef} style={{ position: 'relative' }}>
            <button
              type="button"
              className="topbar-avatar"
              style={{ background: avatarColor }}
              aria-label={displayName}
              aria-haspopup="menu"
              aria-expanded={showUserMenu}
              onClick={() => {
                setShowUserMenu(!showUserMenu);
                setShowThemeMenu(false);
              }}
            >
              <span
                style={{
                  width: '100%',
                  height: '100%',
                  borderRadius: '50%',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontWeight: 600,
                  color: '#fff',
                }}
              >
                {avatarInitial}
              </span>
            </button>
            {userMenuPresence.shouldRender && (
              <div className={`user-dropdown ${userMenuPresence.isVisible ? '' : 'is-closing'}`.trim()}>
                <button
                  className="user-dropdown-item"
                  onClick={() => {
                    setShowProfileModal(true);
                    setShowUserMenu(false);
                  }}
                >
                  <svg width="14" height="14" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z" /></svg>
                  {t('个人信息')}
                </button>
                <button onClick={() => {
                  clearAuthSession(localStorage);
                  setAuthed(false);
                }} className="user-dropdown-item danger">
                  <svg width="14" height="14" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M17 16l4-4m0 0l-4-4m4 4H7m6 4v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1" /></svg>
                  {t('退出登录')}
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      <div className="app-layout">
        {isMobile ? (
          <MobileDrawer
            open={drawerOpen}
            onClose={() => setDrawerOpen(false)}
            title={t('导航菜单')}
            closeLabel={t('关闭导航')}
          >
            <div className="mobile-drawer-header">
              <img src="/logo.svg" alt="Metapi" />
              <span>Metapi</span>
            </div>
            <nav className="mobile-nav">
              {sidebarGroups.map((group) => (
                <div key={group.label} className="mobile-nav-group">
                  <div className="mobile-nav-label">{t(group.label)}</div>
                  {group.items.map((item) => (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.to === '/' || item.to === '/settings'}
                      className={({ isActive }) => `mobile-nav-item ${isActive ? 'active' : ''}`}
                      onClick={() => setDrawerOpen(false)}
                    >
                      {item.icon}
                      <span>{t(item.label)}</span>
                    </NavLink>
                  ))}
                </div>
              ))}
              <div className="mobile-nav-group">
                <div className="mobile-nav-label">{t('更多')}</div>
                {topNavItems.filter((n) => n.to !== '/').map((item) => (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    className={({ isActive }) => `mobile-nav-item ${isActive ? 'active' : ''}`}
                    onClick={() => setDrawerOpen(false)}
                  >
                    <span>{t(item.label)}</span>
                  </NavLink>
                ))}
              </div>
            </nav>
          </MobileDrawer>
        ) : (
          <aside className={`sidebar ${sidebarCollapsed ? 'collapsed' : ''}`}>
            {sidebarGroups.map((group) => (
              <div key={group.label} className="sidebar-group">
                {!sidebarCollapsed && <div className="sidebar-group-label">{t(group.label)}</div>}
                {group.items.map((item) => (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.to === '/' || item.to === '/settings'}
                    className={({ isActive }) => `sidebar-item ${isActive ? 'active' : ''}`}
                    data-tooltip={sidebarCollapsed ? t(item.label) : undefined}
                    aria-label={sidebarCollapsed ? t(item.label) : undefined}
                  >
                    {item.icon}
                    {!sidebarCollapsed && <span>{t(item.label)}</span>}
                  </NavLink>
                ))}
              </div>
            ))}
            <button className="sidebar-collapse-btn" onClick={() => setSidebarCollapsed(!sidebarCollapsed)}>
              <svg width="16" height="16" fill="none" viewBox="0 0 24 24" stroke="currentColor" style={{ transform: sidebarCollapsed ? 'rotate(180deg)' : 'none', transition: 'transform 0.3s ease', flexShrink: 0 }}>
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M11 19l-7-7 7-7m8 14l-7-7 7-7" />
              </svg>
              {!sidebarCollapsed && <span>{t('收起侧边栏')}</span>}
            </button>
          </aside>
        )}

        <main className="main-content">
          <PageTransition>
            <Suspense fallback={<RouteLoadingFallback />}>
              <Routes>
                <Route path="/" element={<Dashboard adminName={displayName} />} />
                <Route path="/sites" element={<Sites />} />
                <Route path="/sites/:id" element={<SiteDetail />} />
                <Route path="/site-announcements" element={<SiteAnnouncements />} />
                <Route path="/accounts" element={<LegacyConnectionsRedirect />} />
                <Route path="/tokens" element={<LegacyConnectionsRedirect />} />
                <Route path="/checkin" element={<CheckinLog />} />
                <Route path="/routes" element={<TokenRoutes />} />
                <Route path="/logs" element={<ProxyLogs />} />
                <Route path="/probe-logs" element={<ProbeLogs />} />
                <Route path="/redaction" element={<Redaction />} />

                <Route path="/settings" element={<Settings />} />
                <Route path="/downstream-keys" element={<DownstreamKeys />} />
                <Route path="/events" element={<ProgramLogs />} />
                <Route path="/backup-restore" element={<ImportExport />} />
                <Route path="/notify" element={<NotificationSettings />} />
                <Route path="/settings/notify" element={<Navigate to="/notify" replace />} />
                <Route path="/models" element={<Models />} />
                <Route path="/model-check" element={<ModelTester />} />
                <Route path="/playground" element={<Navigate to="/model-check" replace />} />
                <Route path="/about" element={<About />} />
                <Route path="*" element={<Navigate to="/" />} />
              </Routes>
            </Suspense>
          </PageTransition>
        </main>
      </div>

      <UserProfileModal
        open={showProfileModal}
        profile={userProfile}
        onClose={() => setShowProfileModal(false)}
        onSave={handleSaveProfile}
        t={t}
      />
      <SearchModal open={showSearch} onClose={() => setShowSearch(false)} />
    </>
  );
}

export default function App() {
  return (
    <I18nProvider>
      <ToastProvider>
        <AppShell />
        <TooltipLayer />
      </ToastProvider>
    </I18nProvider>
  );
}
