import { useState } from 'react';
import { Link } from 'react-router-dom';
import { AnimatePresence, motion } from 'motion/react';
import { Button } from '@/components/ui/button';
import { PageHeading, Section, Stats } from '@/components/shared/ManagementUi';
import {
  PI_STATE_META,
  PiMascot,
  type PiState,
} from '@/components/shared/PiMascot';
import { api } from '../../../api';
import { SITE_DOCS_URL } from '../../../docsLink';
import { resolveUpdateReminderCandidate } from '../../../../shared/updateCenterReminder';
import { useDomainResource } from '@/app/domainResources';
import { cn } from '@/lib/utils';

const SHOWCASE_STATES: PiState[] = [
  'idle',
  'working',
  'success',
  'warning',
  'error',
  'unknown',
];

export default function AboutPage() {
  const status = useDomainResource(['settings', 'tasks'], (signal) => api.getUpdateCenterStatus({ signal }));
  const counts = useDomainResource(['sites', 'models', 'routes', 'accounts', 'tokens', 'oauth'], (signal) => api.getResourceCounts({ signal }));
  const sites = { ...counts, data: counts.data?.sites };
  const models = { ...counts, data: counts.data?.models };
  const routes = { ...counts, data: counts.data?.routes };
  const [piState, setPiState] = useState<PiState>('idle');
  const current = PI_STATE_META[piState];
  const update = status.data ? resolveUpdateReminderCandidate(status.data) : null;
  const errors = [
    { label: '运行版本', resource: status },
    { label: '站点数量', resource: sites },
    { label: '模型数量', resource: models },
    { label: '路由数量', resource: routes },
  ].filter((item) => item.resource.error);

  return (
    <div className="space-y-5">
      <PageHeading
        title="关于 Metapi"
        description="统一管理 AI 上游连接、模型与路由。"
      />
      <Stats
        items={[
          { label: '模型目录', value: models.data?.toLocaleString() ?? '—' },
          { label: '接入站点', value: sites.data?.toLocaleString() ?? '—' },
          { label: '路由规则', value: routes.data?.toLocaleString() ?? '—' },
          { label: '运行版本', value: status.data?.currentVersion ?? '—' },
        ]}
      />

      {errors.map(({ label, resource }) => (
        <div key={label} role="alert" className="cb-pane flex flex-wrap items-center justify-between gap-3 p-4 text-sm">
          <p>{label}读取失败：{resource.error?.message}</p>
          <Button variant="secondary" onClick={() => void resource.reload()}>重试</Button>
        </div>
      ))}

      <div className="grid items-stretch gap-5 lg:grid-cols-2">
        <Section
          title="π"
          description="选择表情预览。"
        >
          <div className="flex flex-col items-center gap-4 rounded-[20px] border border-[var(--cb-line)] bg-[var(--cb-surface-2)] px-6 py-6 text-center">
            <PiMascot state={piState} size={136} follow />
            <div className="min-h-[3.25rem]">
              <AnimatePresence mode="wait">
                <motion.div
                  key={piState}
                  initial={{ opacity: 0, y: 6 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -6 }}
                  transition={{ duration: 0.22 }}
                >
                  <p className="text-base font-semibold tracking-[-0.015em] text-[var(--cb-text)]">
                    {current.heading}
                  </p>
                  <p className="cb-faint mt-1 text-xs">{current.note}</p>
                </motion.div>
              </AnimatePresence>
            </div>
          </div>

          <div
            role="group"
            aria-label="切换 π 的演示状态"
            className="mt-auto flex flex-wrap gap-2 pt-1"
          >
            {SHOWCASE_STATES.map((id) => {
              const active = piState === id;
              return (
                <Button
                  key={id}
                  type="button"
                  size="sm"
                  variant={active ? 'default' : 'secondary'}
                  aria-pressed={active}
                  onClick={() => setPiState(id)}
                  className={cn(!active && 'text-[var(--cb-muted)]')}
                >
                  {PI_STATE_META[id].label}
                </Button>
              );
            })}
          </div>
        </Section>

        <Section
          title="版本与项目"
        >
          {status.loading && <p role="status" className="cb-muted text-sm">正在读取运行信息…</p>}
          {status.data && (
            <div className="space-y-4 text-sm">
              <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-3">
                <dt className="cb-muted">当前运行</dt><dd>{status.data.currentVersion}</dd>
                <dt className="cb-muted">发布通道</dt><dd>{status.data.config.channel === 'development' ? '开发版' : '正式版'}</dd>
                <dt className="cb-muted">最新 Release</dt><dd>{status.data.latestRelease?.displayVersion || '尚未检查'}</dd>
              </dl>
              {update && <p className="text-[var(--cb-primary-ink)]">发现新版本 {update.displayVersion}</p>}
              {status.data.restartPending && <p role="status">更新已准备，等待重启后确认运行版本。</p>}
              {status.data.supported && status.data.lastError && <p role="alert" className="text-[var(--cb-down)]">{status.data.lastError}</p>}
              {!status.data.supported && <p className="cb-muted">当前环境不支持应用内升级：{status.data.reason}</p>}
            </div>
          )}
          <div className="mt-auto flex flex-wrap gap-2.5 border-t border-[var(--cb-line)] pt-4">
            <Button asChild>
              <Link to="/settings#update-center">更新中心</Link>
            </Button>
            <Button asChild variant="secondary">
              <a href={SITE_DOCS_URL} target="_blank" rel="noopener noreferrer">文档</a>
            </Button>
            <Button asChild variant="secondary">
              <a href="https://github.com/cita-777/metapi" target="_blank" rel="noopener noreferrer">GitHub</a>
            </Button>
          </div>
        </Section>
      </div>
    </div>
  );
}
