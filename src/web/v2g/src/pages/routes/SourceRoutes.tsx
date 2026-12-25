import { useState } from 'react';
import { Checkbox, SearchField } from '@/components/ui/controls';
import { cn } from '@/lib/utils';
import { RouteAvatar } from './RouteAvatar';
import type { RouteItem } from './routePresentation';

const SEARCHABLE_FROM = 10;

/** 勾选要合并的路由，已勾选的排在最前。 */
export function SourceRoutes({
  routes,
  value,
  onChange,
}: {
  routes: readonly RouteItem[];
  value: readonly number[];
  onChange: (ids: number[]) => void;
}) {
  const [query, setQuery] = useState('');
  // 只在打开时排一次，勾选过程中位置不跳动。
  const [pinned] = useState(value);
  const needle = query.trim().toLowerCase();
  const rank = (route: RouteItem) => Number(!pinned.includes(Number(route.id)));
  const shown = routes
    .filter((route) => `${route.name ?? ''} ${route.modelId}`.toLowerCase().includes(needle))
    .sort((left, right) => rank(left) - rank(right));
  return (
    <div className="grid gap-2">
      {routes.length >= SEARCHABLE_FROM && (
        <SearchField
          aria-label="搜索路由"
          placeholder={`搜索 ${routes.length} 条路由`}
          value={query}
          onValueChange={setQuery}
        />
      )}
      <div className="max-h-80 overflow-y-auto rounded-[18px] bg-[var(--cb-well)] p-1.5">
        {shown.map((route) => {
          const id = Number(route.id);
          const checked = value.includes(id);
          return (
            <label
              key={route.id}
              className={cn(
                'flex min-h-11 cursor-pointer items-center gap-3 rounded-[13px] px-3 text-sm',
                checked ? 'bg-[var(--cb-surface)] font-semibold' : 'hover:bg-[var(--cb-surface-2)]',
              )}
            >
              <RouteAvatar route={route} size={18} />
              <span translate="no" className="min-w-0 flex-1 truncate">
                {route.name || route.modelId}
              </span>
              <span className="cb-faint shrink-0 text-xs font-normal tabular-nums">
                {route.enabled === false ? '已停用' : `${route.channels.length} 条通道`}
              </span>
              <Checkbox
                checked={checked}
                onCheckedChange={(next) =>
                  onChange(next ? [...value, id] : value.filter((item) => item !== id))
                }
              />
            </label>
          );
        })}
        {shown.length === 0 && (
          <p className="cb-faint py-6 text-center text-xs">
            {routes.length ? '没有匹配的路由' : '还没有可以合并的路由'}
          </p>
        )}
      </div>
    </div>
  );
}
