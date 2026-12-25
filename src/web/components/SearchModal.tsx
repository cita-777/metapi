import { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { api } from '../api.js';
import { formatDateLocal, formatDateTimeMinuteLocal } from '../pages/helpers/checkinLogTime.js';
import { buildAccountFocusPath, buildSiteFocusPath, buildTokenFocusPath } from '../pages/helpers/navigationFocus.js';
import { useI18n } from '../i18n.js';
import { useAnimatedVisibility } from './useAnimatedVisibility.js';
import { useAsyncResource } from './useAsyncResource.js';

interface SiteResult {
  id: number;
  name: string;
  url: string;
}

interface AccountResult {
  isOauth?: boolean;
  id: number;
  username: string | null;
  displayName?: string | null;
  status?: string | null;
  balance?: number | null;
  segment?: 'session' | 'apikey';
  site?: { name: string } | null;
}

interface AccountTokenResult {
  id: number;
  accountId: number;
  name: string;
  tokenGroup?: string | null;
  account?: {
    username?: string | null;
    segment?: 'session' | 'apikey';
  } | null;
  site?: { name: string } | null;
}

interface CheckinLogResult {
  id: number;
  accountId: number;
  message?: string | null;
  createdAt?: string | null;
  account?: { username?: string | null } | null;
}

interface ProxyLogResult {
  id: number;
  modelRequested?: string | null;
  status?: string | null;
  latencyMs?: number | null;
  createdAt?: string | null;
}

interface ModelSearchResult {
  name: string;
  accountCount: number;
  tokenCount: number;
  siteCount: number;
}

interface SearchResult {
  accounts: AccountResult[];
  accountTokens: AccountTokenResult[];
  sites: SiteResult[];
  checkinLogs: CheckinLogResult[];
  proxyLogs: ProxyLogResult[];
  models: ModelSearchResult[];
}

export default function SearchModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useI18n();
  const presence = useAnimatedVisibility(open, 180);
  const [query, setQuery] = useState('');
  const inputRef = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();
  const { data: results, loading, error, reload, reset } = useAsyncResource<SearchResult>(
    async (signal) => {
      const res = await api.search(query, { signal });
      return {
        models: Array.isArray(res?.models) ? res.models : [],
        accounts: Array.isArray(res?.accounts) ? res.accounts : [],
        accountTokens: Array.isArray(res?.accountTokens) ? res.accountTokens : [],
        sites: Array.isArray(res?.sites) ? res.sites : [],
        checkinLogs: Array.isArray(res?.checkinLogs) ? res.checkinLogs : [],
        proxyLogs: Array.isArray(res?.proxyLogs) ? res.proxyLogs : [],
      };
    },
    { autoLoad: false, enabled: open },
  );

  useEffect(() => {
    if (!open) {
      reset();
      setQuery('');
      return;
    }
    const timer = setTimeout(() => inputRef.current?.focus(), 100);
    return () => clearTimeout(timer);
  }, [open, reset]);

  useEffect(() => {
    if (!open || !query.trim()) return;
    const timer = setTimeout(() => { void reload(); }, 300);
    return () => clearTimeout(timer);
  }, [open, query, reload]);

  const handleInput = (val: string) => {
    if (val === query) return;
    reset();
    setQuery(val);
  };

  const goTo = (path: string) => {
    onClose();
    navigate(path);
  };

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && open) onClose();
    };
    document.addEventListener('keydown', handler);
    return () => document.removeEventListener('keydown', handler);
  }, [open, onClose]);

  if (!presence.shouldRender) return null;

  const hasResults = results && (
    results.models.length
    || results.accounts.length
    || results.accountTokens.length
    || results.sites.length
    || results.checkinLogs.length
    || results.proxyLogs.length
  );

  return (
    <div className={`modal-backdrop ${presence.isVisible ? '' : 'is-closing'}`.trim()} onClick={onClose}>
      <div className={`modal-content ${presence.isVisible ? '' : 'is-closing'}`.trim()} style={{ maxWidth: 560, padding: 0 }} onClick={e => e.stopPropagation()}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '14px 16px', borderBottom: '1px solid var(--color-border-light)' }}>
          <svg width="18" height="18" fill="none" viewBox="0 0 24 24" stroke="var(--color-text-muted)">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
          </svg>
          <input
            ref={inputRef}
            value={query}
            onChange={e => handleInput(e.target.value)}
            placeholder={t('搜索站点、账号、模型、日志...')}
            style={{ flex: 1, border: 'none', outline: 'none', fontSize: 14, background: 'transparent', color: 'var(--color-text-primary)' }}
          />
          {loading && <span className="spinner spinner-sm" />}
          <kbd style={{ fontSize: 11, padding: '2px 6px', background: 'var(--color-bg)', border: '1px solid var(--color-border)', borderRadius: 4, color: 'var(--color-text-muted)' }}>ESC</kbd>
        </div>

        <div style={{ maxHeight: 400, overflow: 'auto', padding: '8px 0' }}>
          {error && (
            <div role="alert" style={{ padding: '24px 16px', textAlign: 'center', color: 'var(--color-danger)', fontSize: 13 }}>
              {t('请求失败')}
            </div>
          )}
          {results && !hasResults && (
            <div style={{ padding: '24px 16px', textAlign: 'center', color: 'var(--color-text-muted)', fontSize: 13 }}>
              {t('没有找到匹配结果')}
            </div>
          )}

          {results?.models.length ? (
            <div>
              <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--color-text-muted)', padding: '8px 16px 4px', textTransform: 'uppercase' }}>{t('模型广场')}</div>
              {results.models.map((m) => (
                <button key={m.name} className="search-result-item" onClick={() => goTo(`/models?q=${encodeURIComponent(m.name)}`)}>
                  <svg width="14" height="14" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9.75 17L4 12l5.75-5M14.25 7L20 12l-5.75 5M14 4l-4 16" />
                  </svg>
                  <div>
                    <div style={{ fontWeight: 500 }}>{m.name}</div>
                    <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>
                      {m.accountCount} {t('个账号')} · {m.tokenCount} {t('个令牌')} · {m.siteCount} {t('个站点')}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          ) : null}

          {results?.sites.length ? (
            <div>
              <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--color-text-muted)', padding: '8px 16px 4px', textTransform: 'uppercase' }}>{t('站点')}</div>
              {results.sites.map((s) => (
                <button key={s.id} className="search-result-item" onClick={() => goTo(buildSiteFocusPath(s.id))}>
                  <svg width="14" height="14" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9" />
                  </svg>
                  <div>
                    <div style={{ fontWeight: 500 }}>{s.name}</div>
                    <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>{s.url}</div>
                  </div>
                </button>
              ))}
            </div>
          ) : null}

          {results?.accounts.length ? (
            <div>
              <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--color-text-muted)', padding: '8px 16px 4px', textTransform: 'uppercase' }}>{t('账号')}</div>
              {results.accounts.map((a) => (
                <button
                  key={a.id}
                  className="search-result-item"
                  onClick={() => goTo(a.isOauth ? `/oauth?focusAccountId=${a.id}` : buildAccountFocusPath(a.id, {
                    openRebind: a.status === 'expired',
                    segment: a.segment,
                  }))}
                >
                  <svg width="14" height="14" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z" />
                  </svg>
                  <div>
                    <div style={{ fontWeight: 500 }}>
                      {a.displayName || a.username?.trim() || (a.segment === 'apikey' ? t('API Key 连接') : `ID:${a.id}`)}
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>
                      {a.site?.name || t('未关联站点')}
                      {a.segment === 'apikey' ? ` · ${t('API Key 连接')}` : ''}
                      {' · '}
                      {t('余额')} ${(a.balance || 0).toFixed(2)}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          ) : null}

          {results?.accountTokens.length ? (
            <div>
              <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--color-text-muted)', padding: '8px 16px 4px', textTransform: 'uppercase' }}>{t('账号令牌')}</div>
              {results.accountTokens.map((token) => (
                <button
                  key={token.id}
                  className="search-result-item"
                  onClick={() => goTo(buildTokenFocusPath(token.id))}
                >
                  <svg width="14" height="14" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z" />
                  </svg>
                  <div>
                    <div style={{ fontWeight: 500 }}>{token.name}</div>
                    <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>
                      {(token.account?.username?.trim() || (token.account?.segment === 'apikey' ? t('API Key 连接') : t('未命名')))}
                      {' · '}
                      {token.site?.name || t('未关联站点')}
                      {token.tokenGroup ? ` · ${token.tokenGroup}` : ''}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          ) : null}

          {results?.checkinLogs.length ? (
            <div>
              <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--color-text-muted)', padding: '8px 16px 4px', textTransform: 'uppercase' }}>{t('签到记录')}</div>
              {results.checkinLogs.map((l) => (
                <button key={l.id} className="search-result-item" onClick={() => goTo('/checkin')}>
                  <svg width="14" height="14" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                  </svg>
                  <div>
                    <div style={{ fontWeight: 500 }}>{l.account?.username || `ID:${l.accountId}`}</div>
                    <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>
                      {l.message || '-'} · {formatDateLocal(l.createdAt)}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          ) : null}

          {results?.proxyLogs.length ? (
            <div>
              <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--color-text-muted)', padding: '8px 16px 4px', textTransform: 'uppercase' }}>{t('使用日志')}</div>
              {results.proxyLogs.map((l) => (
                <button key={l.id} className="search-result-item" onClick={() => goTo('/logs')}>
                  <svg width="14" height="14" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2" />
                  </svg>
                  <div>
                    <div style={{ fontWeight: 500 }}>{l.modelRequested || '-'}</div>
                    <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>
                      {l.status || '-'} · {l.latencyMs || 0}ms · {formatDateTimeMinuteLocal(l.createdAt)}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          ) : null}
        </div>

        <div style={{ padding: '8px 16px', borderTop: '1px solid var(--color-border-light)', fontSize: 11, color: 'var(--color-text-muted)', display: 'flex', gap: 12 }}>
          <span><kbd style={{ padding: '1px 4px', background: 'var(--color-bg)', border: '1px solid var(--color-border)', borderRadius: 3 }}>↑↓</kbd> {t('导航')}</span>
          <span><kbd style={{ padding: '1px 4px', background: 'var(--color-bg)', border: '1px solid var(--color-border)', borderRadius: 3 }}>Enter</kbd> {t('打开')}</span>
          <span><kbd style={{ padding: '1px 4px', background: 'var(--color-bg)', border: '1px solid var(--color-border)', borderRadius: 3 }}>Esc</kbd> {t('关闭')}</span>
        </div>
      </div>
    </div>
  );
}
