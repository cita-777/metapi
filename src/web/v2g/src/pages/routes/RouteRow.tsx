import { formatDurationMs } from '../../../../domain/displayFormat';
import { memo, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ChevronDown,
  Copy,
  Download,
  Ellipsis,
  Eye,
  FlaskConical,
  Pencil,
  Power,
  Trash2,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/primitives';
import {
  Checkbox,
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
  Progress,
  Separator,
  Slider,
  Switch,
} from '@/components/ui/controls';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/overlays';
import { toast } from '@/components/ui/toast';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { PiMascot } from '@/components/shared/PiMascot';
import { ChannelPriorityBoard } from './ChannelPriorityBoard';
import {
  ROUTE_LIST_GRID_COLS,
  STATUS_META,
  STRATEGIES,
  channelDisplayShare,
  downloadJson,
  type RouteItem,
} from './routePresentation';
import { useRoutingResources } from './useRoutesResources';
import { cn } from '@/lib/utils';

interface Props {
  route: RouteItem;
  sites: string[];
  eligibleCount: number;
  availability: string;
  isOpen: boolean;
  isSelected: boolean;
  setExpandedId: (id: string | null) => void;
  toggleSelect: (id: string) => void;
  openEditor: (id: string, tab?: 'simulate') => void;
  setPendingDelete: (ids: string[]) => void;
}

/** 查询输入重绘时复用未变化的行，避免重建每行的 Base UI 状态。 */
export const RouteRow = memo(function RouteRow({
  route,
  sites,
  eligibleCount,
  availability,
  isOpen,
  isSelected,
  setExpandedId,
  toggleSelect,
  openEditor,
  setPendingDelete,
}: Props) {
  const { state, mutate, connById, modelById, busy } = useRoutingResources();
  const navigate = useNavigate();
  // 拖动行内权重滑块时仅局部更新实时占比，松手后再一次性提交到全局 store，避免整页重算卡顿
  const [liveWeights, setLiveWeights] = useState<Record<string, number>>({});
  const effectiveRoute = useMemo(() => {
    if (Object.keys(liveWeights).length === 0) return route;
    return {
      ...route,
      channels: route.channels.map((c) =>
        liveWeights[c.connId] !== undefined ? { ...c, weight: liveWeights[c.connId]! } : c,
      ),
    };
  }, [route, liveWeights]);
  const isRegex = route.modelId.startsWith('re:');
  const displayName = route.name || modelById.get(route.modelId)?.name || route.modelId;
  return (
    <Collapsible
      key={route.id}
      open={isOpen}
      onOpenChange={(next) => setExpandedId(next ? route.id : null)}
    >
      <div
        className={cn(
          'cb-row grid min-h-[3.75rem] items-center gap-3 px-4 py-2.5',
          ROUTE_LIST_GRID_COLS,
          isSelected && 'bg-[var(--cb-primary-soft)]/50',
          isOpen && 'bg-[var(--cb-surface-2)]',
        )}
      >
        <div className="flex items-center justify-center" onClick={(e) => e.stopPropagation()}>
          <Checkbox
            aria-label={`选择路由 ${displayName}`}
            checked={isSelected}
            onCheckedChange={() => toggleSelect(route.id)}
          />
        </div>

        <CollapsibleTrigger asChild>
          <button
            type="button"
            aria-expanded={isOpen}
            className="glass-focus flex min-w-0 items-center gap-3 rounded-control-sm text-start"
          >
            <BrandAvatar model={route.modelId} size={26} />
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex items-center gap-1.5">
                <span
                  translate="no"
                  className="truncate text-sm leading-5 font-medium text-foreground"
                  title={displayName}
                >
                  {displayName}
                </span>
                {isRegex && (
                  <Badge variant="tinted" className="h-4.5 px-1.5 text-xs leading-none">
                    正则
                  </Badge>
                )}
              </div>
              {displayName !== route.modelId && (
                <p
                  translate="no"
                  className="truncate font-mono text-xs leading-4 text-muted-foreground"
                  title={route.modelId}
                >
                  {route.modelId}
                </p>
              )}
              {/* 窄屏辅助信息 */}
              <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground lg:hidden">
                <span>{route.channels.length} 通道</span>
                <span>·</span>
                <span>{STRATEGIES[route.strategy].short}</span>
                <span>·</span>
                <span>
                  {availability === 'ready'
                    ? '可调度'
                    : availability === 'blocked'
                      ? '无可用通道'
                      : '已停用'}
                </span>
              </div>
            </div>
          </button>
        </CollapsibleTrigger>

        <div className="hidden text-xs tabular-nums lg:block" title={sites.join('、')}>
          <p className="font-medium text-foreground">{route.channels.length} 条通道</p>
          <p className="text-muted-foreground">
            {eligibleCount} 可用 · {sites.length} 站点
          </p>
        </div>

        <div className="hidden min-w-0 lg:block">
          <Badge variant="outline" className="max-w-full truncate" title={STRATEGIES[route.strategy].label}>
            {STRATEGIES[route.strategy].label}
          </Badge>
        </div>

        <div className="hidden min-w-0 lg:block">
          <Badge
            className="max-w-full truncate"
            variant={
              availability === 'ready'
                ? 'success'
                : availability === 'blocked'
                  ? 'destructive'
                  : 'secondary'
            }
          >
            {availability === 'ready'
              ? '可调度'
              : availability === 'blocked'
                ? '无可用通道'
                : '已停用'}
          </Badge>
        </div>

        <div className="hidden justify-center lg:flex" onClick={(e) => e.stopPropagation()}>
          <Switch
            aria-label={`启用路由 ${displayName}`}
            disabled={busy}
            checked={route.enabled !== false}
            onCheckedChange={(enabled) => {
              void mutate({
                type: 'route.toggle',
                ids: [route.id],
                enabled,
              });
            }}
          />
        </div>

        <div className="flex items-center justify-end gap-0.5" onClick={(e) => e.stopPropagation()}>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon-xs"
                aria-label={`${displayName} 更多操作`}
              >
                <Ellipsis />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem onSelect={() => openEditor(route.id)}>
                <Pencil />
                编辑策略与通道
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => openEditor(route.id, 'simulate')}>
                <FlaskConical />
                选路模拟
              </DropdownMenuItem>
              {modelById.has(route.modelId) && (
                <DropdownMenuItem
                  onSelect={() => navigate(`/models?inspect=${encodeURIComponent(route.modelId)}`)}
                >
                  <Eye />
                  查看模型详情
                </DropdownMenuItem>
              )}
              <DropdownMenuItem
                onSelect={() => {
                  const newId = crypto.randomUUID();
                  void mutate({
                    type: 'route.duplicate',
                    id: route.id,
                    newId,
                  });
                }}
              >
                <Copy />
                复制路由
              </DropdownMenuItem>
              <DropdownMenuItem
                onSelect={() => {
                  downloadJson(`route-${route.id}`, route);
                  toast.success('已导出该路由配置');
                }}
              >
                <Download />
                导出配置
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                onSelect={() => setPendingDelete([route.id])}
                className="text-destructive-ink"
              >
                <Trash2 />
                删除路由
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>

          <CollapsibleTrigger asChild>
            <Button
              type="button"
              variant="ghost"
              size="icon-xs"
              aria-label={isOpen ? '收起通道明细' : '展开通道明细'}
            >
              <ChevronDown
                className={cn('transition-transform duration-200', isOpen && 'rotate-180')}
              />
            </Button>
          </CollapsibleTrigger>
        </div>
      </div>

      {/* 行内展开：1.4.0 优先级轨道拖拽排序 + 权重比例条 + 行内快速开关 */}
      <CollapsibleContent>
        {isOpen && (
          <>
            <Separator />
            <div className="space-y-3 bg-[var(--cb-surface-2)] px-4 py-3.5 lg:ps-10">
              {route.channels.length === 0 ? (
                <div className="flex items-center gap-2.5 text-xs text-muted-foreground">
                  <PiMascot state="idle" size={32} />
                  <span>此路由还没有配置上游通道。</span>
                </div>
              ) : (
                <ChannelPriorityBoard
                  channels={route.channels}
                  strategy={route.strategy}
                  onReorder={(nextChannels) => {
                    void mutate({
                      type: 'route.reorderChannels',
                      routeId: route.id,
                      channels: nextChannels,
                    });
                  }}
                  renderChannel={({ channel: ch, isDragging }) => {
                    const conn = connById.get(ch.connId);
                    const liveWeight = liveWeights[ch.connId] ?? ch.weight;
                    const share = channelDisplayShare(
                      effectiveRoute,
                      liveWeight !== ch.weight ? { ...ch, weight: liveWeight } : ch,
                      state.connections,
                    );
                    const connOff = conn?.status !== 'ok';
                    const channelIdx = route.channels.findIndex(
                      (item) => item.connId === ch.connId,
                    );

                    return (
                      <div
                        className={cn(
                          'grid grid-cols-1 items-center gap-2.5 rounded-xl border border-[var(--cb-line)] bg-[var(--cb-float)] px-3.5 py-2.5 transition-colors hover:border-[var(--cb-line-2)] hover:bg-[var(--cb-surface)] sm:grid-cols-[minmax(0,1.25fr)_minmax(8rem,1fr)_auto]',
                          !ch.on && 'opacity-65',
                          isDragging && 'cb-float border-[var(--cb-primary)]/50',
                        )}
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <span
                            className={cn(
                              'size-2 shrink-0 rounded-full',
                              conn ? STATUS_META[conn.status].dotClass : 'bg-destructive',
                            )}
                          />
                          <div className="min-w-0">
                            <p className="truncate text-xs font-medium text-foreground">
                              {conn ? <span translate="no">{conn.name}</span> : '连接已移除'}
                            </p>
                            <p className="truncate text-xs text-muted-foreground">
                              <span translate="no">{conn?.site ?? ch.connId}</span>
                              {conn && conn.latency > 0 ? ` · ${formatDurationMs(conn.latency)}` : ''}
                            </p>
                          </div>
                        </div>

                        <div className="flex items-center gap-2.5">
                          {route.strategy === 'weighted' ? (
                            <Slider
                              aria-label={`${conn?.name ?? ch.connId} 权重`}
                              value={[liveWeight]}
                              min={0}
                              max={Math.max(100, ch.weight, liveWeight)}
                              step={1}
                              valueBubble
                              disabled={!ch.on || busy || route.routeMode === 'explicit_group'}
                              onValueChange={([weight]) => {
                                setLiveWeights((prev) => ({
                                  ...prev,
                                  [ch.connId]: weight ?? 0,
                                }));
                              }}
                              onValueCommitted={([weight]) => {
                                const committed = weight ?? 0;
                                setLiveWeights((prev) => {
                                  if (!(ch.connId in prev)) return prev;
                                  const next = { ...prev };
                                  delete next[ch.connId];
                                  return next;
                                });
                                if (channelIdx < 0) return;
                                void mutate({
                                  type: 'route.patchChannel',
                                  routeId: route.id,
                                  channelIndex: channelIdx,
                                  patch: { weight: committed },
                                });
                              }}
                              className="flex-1"
                            />
                          ) : (
                            <Progress
                              value={share.pct}
                              className="flex-1"
                              aria-label={`通道权重占比 ${Math.round(share.pct)}%`}
                            />
                          )}
                          <span className="min-w-20 shrink-0 whitespace-nowrap text-end font-mono text-xs text-muted-foreground tabular-nums">
                            {route.strategy === 'weighted'
                              ? `${Math.round(share.pct)}% (w${liveWeight})`
                              : `${Math.round(share.pct)}%`}
                          </span>
                        </div>

                        <div className="flex items-center justify-end gap-2">
                          {conn && connOff && (
                            <Button
                              type="button"
                              size="xs"
                              variant="ghost"
                              className="text-warning-ink"
                              onClick={() => {
                                void mutate({
                                  type: 'connection.toggle',
                                  ids: [conn.id],
                                  enabled: true,
                                });
                              }}
                            >
                              <Power className="size-3" />
                              启用连接
                            </Button>
                          )}
                          <Switch
                            aria-label={`切换通道 ${conn?.name ?? ch.connId}`}
                            disabled={busy || route.routeMode === 'explicit_group'}
                            checked={ch.on}
                            onCheckedChange={(on) => {
                              if (channelIdx < 0) return;
                              void mutate({
                                type: 'route.patchChannel',
                                routeId: route.id,
                                channelIndex: channelIdx,
                                patch: { on },
                              });
                            }}
                          />
                        </div>
                      </div>
                    );
                  }}
                />
              )}

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <Button type="button" size="xs" onClick={() => openEditor(route.id)}>
                  <Pencil />
                  编辑策略与权重
                </Button>
                <Button
                  type="button"
                  size="xs"
                  variant="secondary"
                  onClick={() => openEditor(route.id, 'simulate')}
                >
                  <FlaskConical />
                  模拟选路
                </Button>
                {modelById.has(route.modelId) && (
                  <Button
                    type="button"
                    size="xs"
                    variant="ghost"
                    onClick={() => navigate(`/models?inspect=${encodeURIComponent(route.modelId)}`)}
                  >
                    <Eye />
                    查看模型
                  </Button>
                )}
              </div>
            </div>
          </>
        )}
      </CollapsibleContent>
    </Collapsible>
  );
});
