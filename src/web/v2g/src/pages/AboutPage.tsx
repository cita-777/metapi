import { Link } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Waiting } from '@/components/shared/Lamps';
import { ErrorText } from '@/components/shared/ErrorText';
import { PageHeading } from '@/components/shared/ManagementUi';
import { PiCapsule } from '@/components/shared/PiCapsule';
import { cn } from '@/lib/utils';
import { api } from '../../../api';
import { SITE_DOCS_URL } from '../../../docsLink';
import { resolveUpdateReminderCandidate } from '../../../../shared/updateCenterReminder';
import { useDomainResource } from '@/app/domainResources';

export default function AboutPage() {
  const status = useDomainResource(['settings', 'tasks'], (signal) => api.updates.status({ signal }));
  const update = status.data ? resolveUpdateReminderCandidate(status.data) : null;
  const pending = status.data?.restartPending === true;
  return (
    <div className="flex min-h-[calc(100svh-9rem)] flex-col">
      <PageHeading title="关于" />
      <div className="flex flex-1 items-center justify-center pt-6">
        <PiCapsule
          state={status.error ? 'unknown' : 'idle'}
          className={cn(
            status.data && (pending || update)
              ? 'justify-between max-sm:flex-col max-sm:rounded-4xl! max-sm:pt-4 sm:pl-7'
              : 'justify-center px-7',
          )}
          below={
            <div className="flex flex-wrap justify-center gap-1 max-sm:-mx-3 max-sm:[&_a]:px-2">
              <Button asChild variant="ghost">
                <Link to="/settings#update-center">更新中心</Link>
              </Button>
              <Button asChild variant="ghost">
                <a href={SITE_DOCS_URL} target="_blank" rel="noopener noreferrer">
                  文档
                </a>
              </Button>
              <Button asChild variant="ghost">
                <a href="https://github.com/cita-777/metapi" target="_blank" rel="noopener noreferrer" translate="no">
                  GitHub
                </a>
              </Button>
            </div>
          }
        >
          {status.data ? (
            <>
              <p
                translate="no"
                className="min-w-0 text-center text-2xl wrap-anywhere font-semibold tracking-[-0.03em] tabular-nums sm:text-[1.75rem]"
              >
                {status.data.currentVersion}
              </p>
              {pending ? (
                <p role="status" className="cb-muted shrink-0 text-sm max-sm:pb-2 sm:pr-5">
                  重启后更新
                </p>
              ) : (
                update && (
                  <Button asChild className="h-auto min-h-13 min-w-0 max-w-full px-5 py-2 text-center whitespace-normal wrap-anywhere max-sm:w-full max-sm:px-3">
                    <Link to="/settings#update-center">{`发现新版本 ${update.displayVersion}`}</Link>
                  </Button>
                )
              )}
            </>
          ) : status.error ? (
            <>
              <p role="alert" className="min-w-0 flex-1 text-sm">
                <ErrorText error={status.error} expandable />
              </p>
              <Button size="sm" variant="ghost" onClick={() => void status.reload()}>
                重试
              </Button>
            </>
          ) : (
            <Waiting label="正在读取版本…" />
          )}
        </PiCapsule>
      </div>
    </div>
  );
}
