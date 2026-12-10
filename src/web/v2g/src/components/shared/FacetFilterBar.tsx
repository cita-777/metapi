import { formatMessage, useI18n } from '../../../../i18n';
import { useState } from 'react';
import { ChevronDown, SlidersHorizontal, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/primitives';
import { Card } from '@/components/ui/primitives';
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from '@/components/ui/controls';
import { Separator } from '@/components/ui/controls';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { siteColor, siteMonogram, type FacetOption } from '@/lib/modelPresentation';
import { cn } from '@/lib/utils';

export interface FacetGroupConfig {
  id: string;
  label: string;
  items: FacetOption[];
  value: string | null;
  onChange: (value: string | null) => void;
  allLabel?: string;
  initialLimit?: number;
}

export function FacetFilterBar({
  groups,
  total,
  totalAll,
  defaultOpen = false,
  onReset,
}: {
  groups: FacetGroupConfig[];
  total: number;
  totalAll?: number;
  defaultOpen?: boolean;
  onReset: () => void;
}) {
  const { t, language } = useI18n();
  const [open, setOpen] = useState(defaultOpen);
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>(
    {},
  );
  const activeGroups = groups.filter((g) => g.value !== null);

  return (
    <Card material="regular" elevation="flat" size="sm" className="gap-0 py-0">
      <Collapsible open={open} onOpenChange={setOpen}>
        <div className="flex flex-wrap items-center gap-2 px-3.5 py-2.5">
          <CollapsibleTrigger asChild>
            <Button
              type="button"
              variant={open || activeGroups.length > 0 ? 'tinted' : 'secondary'}
              size="sm"
              className="gap-1.5"
            >
              <SlidersHorizontal className="size-3.5" />
              <span>筛选条件</span>
              {activeGroups.length > 0 && (
                <Badge
                  variant="default"
                  className="h-4.5 min-w-4.5 px-1 text-xs"
                >
                  {activeGroups.length}
                </Badge>
              )}
              <ChevronDown
                className={cn(
                  'size-3.5 opacity-75 transition-transform duration-200',
                  open && 'rotate-180',
                )}
              />
            </Button>
          </CollapsibleTrigger>

          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5 max-sm:order-3 max-sm:basis-full">
            {activeGroups.map((g) => {
              const found = g.items.find((it) => it.key === g.value);
              return (
                <Badge
                  key={g.id}
                  variant="tinted"
                  className="h-7 gap-1.5 pe-1.5 text-xs font-medium"
                >
                  <span className="text-muted-foreground">{g.label}:</span>
                  {found?.brand ? (
                    <BrandAvatar brand={found.brand} size={13} />
                  ) : found?.siteAccent !== undefined ? (
                    <span
                      style={{
                        backgroundColor:
                          found.siteAccent || siteColor(found.label),
                      }}
                      translate={found.translate === false ? 'no' : undefined}
                      className="inline-flex h-4 min-w-4 shrink-0 items-center justify-center overflow-hidden rounded-sm px-1 text-xs leading-none font-bold tracking-tight text-white tabular-nums"
                    >
                      {siteMonogram(found.label)}
                    </span>
                  ) : null}
                  <span translate={found?.translate === false ? 'no' : undefined} className="max-w-36 truncate">
                    {found?.label ?? g.value}
                  </span>
                  <button
                    type="button"
                    aria-label={`移除 ${g.label} 筛选`}
                    onClick={() => g.onChange(null)}
                    className="glass-focus inline-flex size-4 items-center justify-center rounded-full hover:bg-primary/20"
                  >
                    <X className="size-3" />
                  </button>
                </Badge>
              );
            })}
            {activeGroups.length > 1 && (
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={onReset}
                className="text-muted-foreground hover:text-foreground"
              >
                清除全部
              </Button>
            )}
            {activeGroups.length === 0 && (
              <span className="text-xs text-muted-foreground">
                {formatMessage('展开按 {groups} 快速筛选', { groups: groups.map((g) => t(g.label)).join(language === 'en' ? ', ' : '、') }, t)}
              </span>
            )}
          </div>

          <span className="ms-auto shrink-0 text-xs text-muted-foreground tabular-nums">
            命中{' '}
            <strong className="font-semibold text-foreground">
              {total.toLocaleString()}
            </strong>
            {totalAll !== undefined && total !== totalAll
              ? ` / ${totalAll.toLocaleString()}`
              : ''}{' '}
            项
          </span>
        </div>

        <CollapsibleContent>
          {open && (
            <>
              <Separator />
              <div className="space-y-3 px-3.5 py-3">
                {groups.map((group) => {
                  const limit = group.initialLimit ?? 10;
                  const isExpanded = Boolean(expandedGroups[group.id]);
                  const shown =
                    isExpanded || group.items.length <= limit + 2
                      ? group.items
                      : group.items.slice(0, limit);
                  const hiddenCount = group.items.length - shown.length;
                  const pinned =
                    group.value && !shown.some((i) => i.key === group.value)
                      ? group.items.find((i) => i.key === group.value)
                      : undefined;

                  return (
                    <div
                      key={group.id}
                      className="grid grid-cols-1 gap-2 sm:grid-cols-[4.5rem_1fr] sm:items-start"
                    >
                      <span className="inline-flex h-7 items-center text-xs font-medium text-muted-foreground">
                        {group.label}
                      </span>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Button
                          type="button"
                          size="xs"
                          variant={
                            group.value === null ? 'default' : 'secondary'
                          }
                          aria-pressed={group.value === null}
                          onClick={() => group.onChange(null)}
                          className="h-7 px-2.5 text-xs"
                        >
                          {group.allLabel ?? '全部'}
                        </Button>
                        {[...shown, ...(pinned ? [pinned] : [])].map((item) => {
                          const active = group.value === item.key;
                          return (
                            <Button
                              key={item.key}
                              type="button"
                              size="xs"
                              variant={active ? 'default' : 'secondary'}
                              aria-pressed={active}
                              onClick={() =>
                                group.onChange(active ? null : item.key)
                              }
                              className="h-7 max-w-52 gap-1.5 px-2.5 text-xs"
                            >
                              {item.brand ? (
                                <BrandAvatar brand={item.brand} size={13} />
                              ) : item.siteAccent !== undefined ? (
                                <span
                                  style={{
                                    backgroundColor:
                                      item.siteAccent || siteColor(item.label),
                                  }}
                                  translate={item.translate === false ? 'no' : undefined}
                                  className={cn(
                                    'inline-flex h-4 min-w-4 shrink-0 items-center justify-center overflow-hidden rounded-sm px-1 text-xs leading-none font-bold tracking-tight text-white tabular-nums',
                                    active &&
                                      'ring-1 ring-white/45 dark:ring-black/25',
                                  )}
                                >
                                  {siteMonogram(item.label)}
                                </span>
                              ) : null}
                              <span translate={item.translate === false ? 'no' : undefined} className="truncate">{item.label}</span>
                              <span
                                className={cn(
                                  'tabular-nums text-xs',
                                  active
                                    ? 'opacity-75'
                                    : 'text-[var(--cb-faint)]',
                                )}
                              >
                                {item.count.toLocaleString()}
                              </span>
                            </Button>
                          );
                        })}
                        {hiddenCount > 0 && (
                          <Button
                            type="button"
                            size="xs"
                            variant="ghost"
                            onClick={() =>
                              setExpandedGroups((prev) => ({
                                ...prev,
                                [group.id]: true,
                              }))
                            }
                            className="h-7 px-2 text-xs text-[var(--cb-primary-ink)]"
                          >
                            更多 {hiddenCount} 项
                          </Button>
                        )}
                        {isExpanded && group.items.length > limit + 2 && (
                          <Button
                            type="button"
                            size="xs"
                            variant="ghost"
                            onClick={() =>
                              setExpandedGroups((prev) => ({
                                ...prev,
                                [group.id]: false,
                              }))
                            }
                            className="h-7 px-2 text-xs text-muted-foreground"
                          >
                            收起
                          </Button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </CollapsibleContent>
      </Collapsible>
    </Card>
  );
}
