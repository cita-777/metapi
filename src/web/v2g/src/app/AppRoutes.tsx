import { useI18n } from '../../../i18n';
import { lazy, Suspense } from 'react';
import { Navigate, Route, Routes, useSearchParams } from 'react-router-dom';

const AboutPage = lazy(() => import('@/pages/AboutPage'));
const MonitorsPage = lazy(() => import('@/pages/MonitorsPage'));
const ModelsPage = lazy(() => import('@/pages/ModelsPage'));
const SitesPage = lazy(() => import('@/pages/SitesPage'));
const AccountsPage = lazy(() => import('@/pages/AccountsPage'));
const OAuthPage = lazy(() => import('@/pages/OAuthPage'));
const TokensPage = lazy(() => import('@/pages/TokensPage'));
const KeysPage = lazy(() => import('@/pages/KeysPage'));
const RoutesPage = lazy(() => import('@/pages/RoutesPage'));
const PlaygroundPage = lazy(() => import('@/pages/PlaygroundPage'));
const DashboardPage = lazy(() => import('@/pages/DashboardPage'));
const LogsPage = lazy(() => import('@/pages/LogsPage'));
const CheckinPage = lazy(() => import('@/pages/CheckinPage'));
const AnnouncementsPage = lazy(() => import('@/pages/AnnouncementsPage'));
const EventsPage = lazy(() => import('@/pages/EventsPage'));
const SettingsPage = lazy(() => import('@/pages/SettingsPage'));
const NotificationsPage = lazy(() => import('@/pages/NotificationsPage'));
const ImportExportPage = lazy(() => import('@/pages/ImportExportPage'));

function AccountsRoute() {
  const [params] = useSearchParams();
  if (params.get('segment') === 'tokens') {
    const target = new URLSearchParams(params);
    target.delete('segment');
    if (target.has('focusAccountId')) {
      target.set('accountId', target.get('focusAccountId')!);
      target.delete('focusAccountId');
    }
    return <Navigate to={`/tokens?${target}`} replace />;
  }
  return <AccountsPage />;
}

export function AppRoutes() {
  const { t } = useI18n();
  return (
    <Suspense fallback={<p role="status" className="cb-muted py-10 text-sm">{t('正在加载页面…')}</p>}>
      <Routes>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/logs" element={<LogsPage />} />
        <Route path="/checkin" element={<CheckinPage />} />
        <Route path="/site-announcements" element={<AnnouncementsPage />} />
        <Route path="/events" element={<EventsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/settings/notify" element={<NotificationsPage />} />
        <Route path="/settings/import-export" element={<ImportExportPage />} />
        <Route path="/about" element={<AboutPage />} />
        <Route path="/monitor" element={<MonitorsPage />} />
        <Route path="/models" element={<ModelsPage />} />
        <Route path="/sites" element={<SitesPage />} />
        <Route path="/accounts" element={<AccountsRoute />} />
        <Route path="/oauth" element={<OAuthPage />} />
        <Route path="/tokens" element={<TokensPage />} />
        <Route path="/downstream-keys" element={<KeysPage />} />
        <Route path="/routes" element={<RoutesPage />} />
        <Route path="/playground" element={<PlaygroundPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Suspense>
  );
}
