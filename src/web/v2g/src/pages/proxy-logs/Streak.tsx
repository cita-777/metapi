import { useDomainResource } from '@/app/domainResources';
import { GuardedLink } from '@/components/shared/ManagementUi';
import { cn } from '@/lib/utils';
import { api } from '../../../../api';
import { logLamp } from './logPresentation';

/** 一条连接或一个站点最近几次调用，旧的在左。是偶尔失败一次，还是一直这样，一眼能看出来。 */
export function Streak({ of, here, className }: {
  of: { accountId: number } | { siteId: number };
  /** 正在看的那一次，画高一些。 */
  here?: number;
  className?: string;
}) {
  const [[field, id]] = Object.entries(of) as [[string, number]];
  const calls = useDomainResource(
    ['usage'],
    async (signal) => (await api.getInsightLogs({ ...of, limit: 24, offset: 0 }, { signal })).items,
    { resourceKey: `${field}:${id}` },
  ).data;
  // 只有几次还看不出什么。
  if (!calls || calls.length < 4) return null;
  const failed = calls.filter((log) => logLamp(log) === 'error' || logLamp(log) === 'warn').length;
  const succeeded = calls.filter((log) => logLamp(log) === 'on').length;
  return (
    <GuardedLink
      to={`/logs?${field}=${id}`}
      className={cn(
        'group flex w-fit flex-wrap items-center gap-x-3 gap-y-1.5 rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-ring',
        className,
      )}
    >
      <span aria-hidden="true" className="cb-streak">
        {[...calls].reverse().map((log) => (
          <span key={log.id} data-state={logLamp(log)} data-here={log.id === here || undefined} />
        ))}
      </span>
      <span className="cb-muted text-xs underline-offset-4 group-hover:underline">
        {failed === 0
          ? succeeded === calls.length
            ? `最近 ${calls.length} 次都成功了`
            : `最近 ${calls.length} 次没有失败`
          : failed === calls.length
            ? `最近 ${calls.length} 次全部失败`
            : `最近 ${calls.length} 次失败了 ${failed} 次`}
      </span>
    </GuardedLink>
  );
}
