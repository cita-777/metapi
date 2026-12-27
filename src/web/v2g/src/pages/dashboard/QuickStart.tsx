import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, Check, Globe, KeyRound, UserRoundCheck } from 'lucide-react';
import { SITE_DOCS_URL } from '../../../../docsLink';
import { useI18n } from '../../../../i18n';
import { Button } from '@/components/ui/button';
import { CorbelLand } from '@/components/ui/corbel-dashboard';
import { Fold } from '@/components/shared/Fold';
import { PiMascot } from '@/components/shared/PiMascot';
import { cn } from '@/lib/utils';
import type { ManagementAccount, useDownstreamKeys } from '../management/resourceQueries';
import { addConnectionPath } from '../management/siteSetup';
import type { ConnectionSwitches } from '../management/useConnectionSwitches';

const CREDENTIALS = [
  { to: '/sites?create=1&from=dashboard', icon: Globe, title: '中转站或第三方', note: '公益站、New API、DeepSeek 等' },
  { to: `${addConnectionPath()}&from=dashboard`, icon: KeyRound, title: '官方 API Key', note: 'OpenAI、Claude、Gemini' },
  { to: '/oauth?create=1', icon: UserRoundCheck, title: '订阅账号', note: 'Codex、Claude、Antigravity' },
];

function Step({ index, title, done, current, action, children }: {
  index: number;
  title: string;
  done: boolean;
  current: boolean;
  action?: { to: string; label: string };
  children?: ReactNode;
}) {
  return (
    <li className="flex gap-3.5 py-4" aria-current={current ? 'step' : undefined}>
      <span className="flex h-9 shrink-0 items-center">
        <span
          className={cn(
            'grid size-7 place-items-center rounded-full text-xs font-semibold',
            done
              ? 'bg-[var(--cb-up-soft)] text-[var(--cb-up)]'
              : current
                ? 'bg-primary text-primary-foreground'
                : 'cb-well cb-muted',
          )}
        >
          {done ? <Check size={14} aria-hidden="true" /> : index}
          {done && <span className="sr-only">已完成</span>}
        </span>
      </span>
      <div className="min-w-0 flex-1">
        <div className="flex min-h-9 flex-wrap items-center justify-between gap-x-4 gap-y-2.5">
          <h3 className={cn('text-sm font-semibold', !current && 'cb-muted')}>{title}</h3>
          {/* 只有正在进行的一步给出按钮。 */}
          {current && action && (
            <Button asChild size="sm">
              <Link to={action.to}>{action.label}</Link>
            </Button>
          )}
        </div>
        {children}
      </div>
    </li>
  );
}

const isOpen = ({ status, site }: ManagementAccount) => status === 'active' && site.status === 'active';
const isReady = (account: ManagementAccount) => isOpen(account) && account.modelCount > 0;

/** 从添加连接到第一次调用。连接可用并且调用过之后不再显示。 */
export function QuickStart({ accounts, keys, power, called }: {
  accounts: readonly ManagementAccount[];
  keys: Pick<ReturnType<typeof useDownstreamKeys>, 'data' | 'error'>;
  power: ConnectionSwitches;
  called: boolean;
}) {
  // 概况刷新失败时会沿用旧结果，密钥用量能更早看出已经调用过。
  const used = called || Boolean(keys.data?.some((key) => key.usedRequests > 0));
  const connected = accounts.some(isReady);
  if (used && accounts.length > 0) {
    // 在下面的列表里拨开关时，这张卡片不会突然出现或消失，免得要拨的那一行跑掉。
    const shown = !accounts.some((account) => isReady(power.placed(account)));
    return <Fold>{shown && <Unusable accounts={accounts} power={power} connected={connected} />}</Fold>;
  }
  // 等密钥数据到了再显示步骤，避免“创建密钥”闪现一下又变成已完成。
  const known = accounts.length === 0 || Boolean(keys.data || keys.error);
  return (
    <Fold>
      {known && (
        <Steps
          empty={accounts.length === 0}
          problem={connected ? '' : whyUnusable(accounts, power)}
          hasKey={keys.data?.some((key) => key.enabled) ?? false}
          used={used}
        />
      )}
    </Fold>
  );
}

function whyUnusable(accounts: readonly ManagementAccount[], { models }: ConnectionSwitches): string {
  if (accounts.some(models.isReading)) return '正在读取模型…';
  return accounts.some(isOpen) ? '连接已启用，但没有读到模型。' : '连接都已停用，或者凭据已失效。';
}

/** 调用过，但是现在一个能用的连接都没有。刚恢复时先说一声，下次再收起。 */
function Unusable({ accounts, power, connected }: {
  accounts: readonly ManagementAccount[];
  power: ConnectionSwitches;
  connected: boolean;
}) {
  const title = connected ? '有可用的连接了' : '没有可用的连接';
  return (
    <CorbelLand label={title} className="cb-pane flex flex-wrap items-center gap-4 p-5 max-sm:p-4">
      <PiMascot state={connected ? 'success' : 'warning'} size={48} />
      <div className="min-w-0 basis-56 flex-1">
        <h2 className="text-base font-semibold">{title}</h2>
        <p className="cb-muted mt-0.5 text-sm">
          {connected ? `${accounts.filter(isReady).length} 个连接可用` : whyUnusable(accounts, power)}
        </p>
      </div>
      <Button asChild>
        {connected ? <Link to="/playground">试一次调用</Link> : <Link to="/sites">查看连接</Link>}
      </Button>
    </CorbelLand>
  );
}

function Steps({ empty, problem, hasKey, used }: {
  /** 还没有添加过连接。 */
  empty: boolean;
  /** 连接为什么不能用，能用时为空。 */
  problem: string;
  hasKey: boolean;
  used: boolean;
}) {
  const { language } = useI18n();
  const connected = !empty && !problem;
  return (
    <CorbelLand label="快速开始" className="cb-pane p-6 max-sm:p-4">
      <h2 className="text-lg font-semibold">三步开始使用</h2>
      <ol className="mt-1 divide-y divide-[var(--cb-line)]">
        <Step
          index={1}
          title="添加连接"
          done={connected}
          current={!connected}
          action={empty ? undefined : { to: '/sites', label: '查看连接' }}
        >
          {!empty && problem && <p className="cb-muted mt-1 text-sm">{problem}</p>}
          {empty && (
            <div className="mt-3 grid gap-2.5 md:grid-cols-3">
              {CREDENTIALS.map(({ to, icon: Icon, title, note }) => (
                <Link
                  key={to}
                  to={to}
                  className="cb-well group flex flex-col gap-1 rounded-2xl p-4 outline-none transition-colors hover:bg-[var(--cb-primary-soft)] focus-visible:ring-3 focus-visible:ring-ring/40"
                >
                  <span className="flex items-center gap-2 text-sm font-semibold">
                    <Icon size={16} className="shrink-0 text-[var(--cb-primary-ink)]" aria-hidden="true" />
                    <span className="min-w-0 flex-1">{title}</span>
                    <ArrowRight size={14} className="cb-faint shrink-0 transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
                  </span>
                  <span className="cb-muted text-xs leading-relaxed">{note}</span>
                </Link>
              ))}
            </div>
          )}
        </Step>
        <Step
          index={2}
          title="创建密钥，填进你的应用"
          done={hasKey}
          current={connected && !hasKey}
          action={{ to: '/downstream-keys?create=1', label: '创建密钥' }}
        />
        <Step
          index={3}
          title="试一次调用"
          done={used}
          current={connected && hasKey && !used}
          action={{ to: '/playground', label: '打开操练场' }}
        />
      </ol>
      <p className="cb-muted flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-[var(--cb-line)] pt-4 text-control">
        <Link className="underline underline-offset-4" to="/settings/import-export">从备份导入</Link>
        <a
          className="underline underline-offset-4"
          href={`${SITE_DOCS_URL}${language === 'zh' ? '/zh' : ''}/getting-started`}
          target="_blank"
          rel="noreferrer"
        >
          使用文档
        </a>
      </p>
    </CorbelLand>
  );
}
