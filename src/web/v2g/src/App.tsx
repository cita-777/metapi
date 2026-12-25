import { MotionConfig } from 'motion/react';
import { BrowserRouter } from 'react-router-dom';
import { AnimateUIProvider } from '@animate-ui/react/provider';
import { LiquidProvider } from '@/components/liquid-charts/liquid-provider';
import { I18nProvider } from './i18n';
import { AppShell } from './app/AppShell';
import { AuthScreen } from './app/AuthScreen';
import { ThemePreferencesProvider } from './app/ThemePreferences';
import { useAdminSession } from './app/useAdminSession';

function AuthenticatedApp() {
  const auth = useAdminSession();
  if (auth.status !== 'authenticated' || !auth.authInfo)
    return <AuthScreen auth={auth} />;
  return (
    <AppShell
      key={auth.session.generation}
      session={auth.session}
      authInfo={auth.authInfo}
      onLogout={auth.logout}
    />
  );
}

export function App() {
  return (
    <BrowserRouter>
      <I18nProvider>
        <ThemePreferencesProvider>
          <AnimateUIProvider tempo={0.95} checkAnimation="pop">
            <LiquidProvider>
              <MotionConfig reducedMotion="user">
                <AuthenticatedApp />
              </MotionConfig>
            </LiquidProvider>
          </AnimateUIProvider>
        </ThemePreferencesProvider>
      </I18nProvider>
    </BrowserRouter>
  );
}
