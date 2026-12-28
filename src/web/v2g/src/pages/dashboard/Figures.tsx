import { Link } from 'react-router-dom';
import { CorbelCount, CorbelInfoDot } from '@/components/ui/corbel-dashboard';
import { cn } from '@/lib/utils';
import { formatInteger, formatUsd } from '../../../../domain/displayFormat';
import { formatCompactNumber, formatCompactUsd, type DashboardProjection } from './dashboardPresentation';

type Corbel = DashboardProjection['corbel'];

/** 标题下面的一行：评分和路由。标题已经说过的不再说。 */
export function HealthLine({ corbel, stale, headline, className }: {
  corbel: Corbel;
  /** 数据已经过期或上次刷新失败，还没有读到新数据。 */
  stale: boolean;
  /** 标题在说别的事，评分的结论写在这里。 */
  headline: boolean;
  className?: string;
}) {
  const { healthScore: score, readyRoutes, totalRoutes } = corbel;
  const scored = Number.isFinite(score);
  const words = scored && stale ? '上次的评分，还没有更新' : headline ? corbel.healthHeadline : '';
  return (
    <div className={cn('flex min-h-5 flex-wrap items-center gap-x-4 gap-y-1 text-control', className)}>
      {words && <p>{words}</p>}
      {scored && (
        <span className="cb-muted flex items-center gap-1 tabular-nums">
          {`健康评分 ${Math.round(score)}`}
          <CorbelInfoDot text="近 24 小时：成功率占 60%，响应速度占 20%，可用连接占 20%。" />
        </span>
      )}
      {totalRoutes > 0 && (
        <Link
          to="/routes"
          className="cb-muted rounded-sm tabular-nums underline-offset-4 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring"
        >
          {`${readyRoutes}/${totalRoutes} 条路由可用`}
        </Link>
      )}
    </div>
  );
}

/** 和前一天比。用得多还是少没有好坏，只写清楚变了多少。 */
function against(delta: number | undefined): string | undefined {
  if (delta === undefined) return undefined;
  const percent = Math.round(Math.abs(delta) * 100);
  if (percent === 0) return '和前一天持平';
  return delta > 0 ? `比前一天多 ${formatInteger(percent)}%` : `比前一天少 ${percent}%`;
}

function Figure({ to, label, value, format, exact, note, aside }: {
  to: string;
  label: string;
  value: number;
  format: (value: number) => string;
  /** 悬停时显示的完整数值。 */
  exact?: string;
  note?: string;
  /** 说明后面另外的去处。 */
  aside?: { to: string; text: string };
}) {
  return (
    <div className="group relative -mx-2 min-w-0 rounded-xl px-2">
      <Link
        to={to}
        title={exact}
        className="block outline-none after:absolute after:inset-0 after:rounded-xl focus-visible:after:ring-2 focus-visible:after:ring-ring"
      >
        <span className="cb-muted block text-control group-hover:text-[var(--cb-text)]">{label}</span>
        <span className="mt-2 block truncate text-[clamp(1.875rem,1rem+2.5cqi,2.75rem)] leading-[1.05] font-semibold tracking-[-0.055em] [font-variant-numeric:proportional-nums]">
          <CorbelCount value={value} format={(shown) => format(Number.isFinite(value) ? shown : Number.NaN)} />
        </span>
      </Link>
      <p className="cb-faint mt-2 flex min-h-5 flex-wrap gap-x-3 text-xs tabular-nums">
        {note && <span>{note}</span>}
        {aside && (
          <Link
            to={aside.to}
            className="relative z-[1] rounded-sm underline-offset-4 outline-none hover:text-[var(--cb-text)] hover:underline focus-visible:ring-2 focus-visible:ring-ring"
          >
            {aside.text}
          </Link>
        )}
      </p>
    </div>
  );
}

/** 成功率，和前一天差了 1 个百分点以上才写前一天的。 */
function successNote(rate: number, delta: number | undefined): string | undefined {
  if (!Number.isFinite(rate)) return undefined;
  const before = Math.floor(rate) - Math.round(delta ?? 0);
  return before === Math.floor(rate) ? `成功率 ${before}%` : `成功率 ${Math.floor(rate)}%，前一天 ${before}%`;
}

/** 四个最常看的数，直接写在页面上，点开是对应的列表。 */
export function Figures({ corbel }: { corbel: Corbel }) {
  const { activeConnections, totalConnections } = corbel;
  return (
    <section aria-label="核心指标" className="@container">
      {/* 右边留出 π 坐的地方。 */}
      <div className="grid grid-cols-2 gap-6 @min-[52rem]:grid-cols-4 @min-[52rem]:pr-24">
        {Number.isFinite(corbel.totalBalance) ? (
          <Figure
            to="/sites"
            label="总余额"
            value={corbel.totalBalance}
            format={formatCompactUsd}
            exact={formatUsd(corbel.totalBalance, { exact: true })}
            note={`${activeConnections}/${totalConnections} 个连接可用`}
          />
        ) : (
          // 只用 API Key 接入时读不到余额。
          <Figure
            to="/sites"
            label="可用连接"
            value={activeConnections}
            format={(value) => `${Math.round(value)}/${totalConnections}`}
          />
        )}
        <Figure
          to="/logs"
          label="24h 消耗"
          value={corbel.spend24h}
          format={formatCompactUsd}
          exact={formatUsd(corbel.spend24h, { exact: true })}
          note={against(corbel.spendDelta)}
        />
        <Figure
          to="/logs"
          label="24h 调用"
          value={corbel.calls24h}
          format={formatCompactNumber}
          exact={formatInteger(corbel.calls24h)}
          note={successNote(corbel.successRate24h, corbel.successRateDelta)}
          aside={corbel.failed24h > 0
            ? { to: '/logs?status=failed', text: `失败 ${formatInteger(corbel.failed24h)} 次` }
            : undefined}
        />
        <Figure
          to="/logs"
          label="24h Token"
          value={corbel.tokens24h}
          format={formatCompactNumber}
          exact={formatInteger(corbel.tokens24h)}
          note={against(corbel.tokensDelta)}
        />
      </div>
    </section>
  );
}
