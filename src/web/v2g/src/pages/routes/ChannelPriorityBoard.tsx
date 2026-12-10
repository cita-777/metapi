import {
  Fragment,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from 'react';
import { ArrowUpToLine, Layers, Plus } from 'lucide-react';
import { Badge } from '@/components/ui/primitives';
import {
  applyChannelPriorityDrop,
  buildChannelPriorityBuckets,
  moveChannelByStep,
  type ChannelDropTarget,
  type RouteChannel,
  type Strategy,
} from './routePresentation';
import { cn } from '@/lib/utils';

const DRAG_THRESHOLD_PX = 5;
const FLIP_DURATION_MS = 280;
const SWAP_COOLDOWN_MS = 110;
const SETTLE_DURATION_MS = 260;

function isInteractiveControl(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return Boolean(
    target.closest(
      'button, a, input, textarea, select, label, [role="switch"], [role="slider"], [role="combobox"], [data-slot="slider"], [data-slot="stepper"], [data-slot="switch"], [data-no-drag]',
    ),
  );
}

function sameChannelOrder(a: RouteChannel[], b: RouteChannel[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i]!.connId !== b[i]!.connId || (a[i]!.priority ?? 0) !== (b[i]!.priority ?? 0)) {
      return false;
    }
  }
  return true;
}

function findScrollAncestor(el: HTMLElement | null): HTMLElement | null {
  let cur = el?.parentElement ?? null;
  while (cur) {
    const style = getComputedStyle(cur);
    if (/(auto|scroll)/.test(style.overflowY) && cur.scrollHeight > cur.clientHeight + 2) {
      return cur;
    }
    cur = cur.parentElement;
  }
  return null;
}

function tierSubtitle(bucketIndex: number): string {
  if (bucketIndex === 0) return '主力梯队 · 优先调度';
  if (bucketIndex === 1) return '备用梯队 · 主力不可用时顺延';
  return `顺延梯队 · P${bucketIndex - 1} 不可用时接管`;
}

export interface ChannelDragRenderContext {
  channel: RouteChannel;
  bucketIndex: number;
  isDragging: boolean;
}

interface RestingRect {
  top: number;
  bottom: number;
  height: number;
  midY: number;
  left: number;
  right: number;
}

interface ActiveDragVisual {
  connId: string;
  dx: number;
  dy: number;
  settling: boolean;
  hoveredNewTier: number | null;
}

/**
 * 无把手、原位液态 FLIP 拖拽排序面板：
 * - 直接按住任意账号卡片非控件区域即可拖动，无需占用空间的拖拽把手，也不生成割裂的小悬浮定位盒；
 * - 被拖动的真实账号卡片本身以液态玻璃质感浮起并紧随指针（轻微横向阻尼摆动 + 抬升阴影）；
 * - 拖动经过其他卡片或跨梯队时，其余卡片与梯队通过 FLIP 弹簧动画如水流般平滑让位，松手后卡片弹性归位；
 * - 顶部定高条原地变形为「提升为新 P0」、梯队间隙就地亮起「插入新档位」、底部常驻「拆分到新档位」，全程 0px 突兀跳动。
 */
export function ChannelPriorityBoard({
  channels,
  strategy,
  compact = false,
  onReorder,
  renderChannel,
}: {
  channels: RouteChannel[];
  strategy: Strategy;
  compact?: boolean;
  onReorder: (nextChannels: RouteChannel[]) => void;
  renderChannel: (ctx: ChannelDragRenderContext) => ReactNode;
}) {
  const boardRef = useRef<HTMLDivElement>(null);
  const itemRefs = useRef(new Map<string, HTMLDivElement>());
  const prevRectsRef = useRef(new Map<string, { left: number; top: number }>());
  const restingRectsRef = useRef(new Map<string, RestingRect>());
  const restingScrollTopRef = useRef(0);
  const scrollHostRef = useRef<HTMLElement | null>(null);
  const settlingIdRef = useRef<string | null>(null);

  // 拖拽中的实时预览列表：松手后一次性提交，Esc 可一键无损还原
  const [previewChannels, setPreviewChannels] = useState<RouteChannel[] | null>(null);
  const [dragVisual, setDragVisual] = useState<ActiveDragVisual | null>(null);

  const displayedChannels = previewChannels ?? channels;
  const orderKey = displayedChannels.map((c) => `${c.connId}:${c.priority ?? 0}`).join('|');
  const tierMode = strategy !== 'round_robin';
  const canDrag = displayedChannels.length > 1;

  const buckets = tierMode
    ? buildChannelPriorityBuckets(displayedChannels)
    : [{ priority: 0, displayTier: 0, channels: displayedChannels }];

  const dragMetaRef = useRef<{
    connId: string;
    pointerId: number;
    startX: number;
    startY: number;
    grabOffsetY: number;
    lastClientX: number;
    lastClientY: number;
    lastSwapAt: number;
    activated: boolean;
    initialChannels: RouteChannel[];
  } | null>(null);

  const latestRef = useRef({
    channels,
    displayedChannels,
    tierMode,
    onReorder,
  });
  latestRef.current = { channels, displayedChannels, tierMode, onReorder };

  const settleTimerRef = useRef<number | null>(null);
  const scrollRafRef = useRef<number | null>(null);

  const capturePreFlipRects = useCallback(() => {
    const map = new Map<string, { left: number; top: number }>();
    for (const [id, el] of itemRefs.current.entries()) {
      const r = el.getBoundingClientRect();
      map.set(id, { left: r.left, top: r.top });
    }
    prevRectsRef.current = map;
  }, []);

  // 仅在通道排序/档位变化或卡片拖拽中执行 FLIP 测量，避免滑块调节权重时触发同步重排
  useLayoutEffect(() => {
    const activeId = dragMetaRef.current?.activated ? dragMetaRef.current.connId : null;
    const settlingId = settlingIdRef.current;
    const prevRects = prevRectsRef.current;
    if (!activeId && !settlingId && prevRects.size === 0) return;
    const nextResting = new Map<string, RestingRect>();
    const scrollHost = scrollHostRef.current;
    restingScrollTopRef.current = scrollHost?.scrollTop ?? 0;

    for (const [id, el] of itemRefs.current.entries()) {
      // 临时清掉旧变换，准确读取 React 新布局下的真实静止坐标
      const prevTransform = el.style.transform;
      const prevTransition = el.style.transition;
      el.style.transition = 'none';
      el.style.transform = '';
      const rect = el.getBoundingClientRect();
      nextResting.set(id, {
        top: rect.top,
        bottom: rect.bottom,
        height: rect.height,
        midY: rect.top + rect.height / 2,
        left: rect.left,
        right: rect.right,
      });

      if (id === activeId) {
        // 被拖动卡片立即依据最新静止坐标重算 dy，保持视觉上紧贴鼠标零跳动
        const meta = dragMetaRef.current!;
        const dx = Math.max(-18, Math.min(18, (meta.lastClientX - meta.startX) * 0.16));
        const dy = meta.lastClientY - meta.grabOffsetY - rect.top;
        el.style.transition = 'none';
        el.style.transform = `translate3d(${dx.toFixed(1)}px, ${dy.toFixed(1)}px, 0) scale(1.018)`;
        setDragVisual((prev) => (prev && prev.connId === id ? { ...prev, dx, dy } : prev));
        continue;
      }

      const oldPos = prevRects.get(id);
      if (
        oldPos !== undefined &&
        (Math.abs(oldPos.top - rect.top) > 0.5 || Math.abs(oldPos.left - rect.left) > 0.5)
      ) {
        const deltaX = oldPos.left - rect.left;
        const deltaY = oldPos.top - rect.top;
        const startScale = id === settlingId ? ' scale(1.018)' : '';
        el.style.transform = `translate3d(${deltaX.toFixed(1)}px, ${deltaY.toFixed(1)}px, 0)${startScale}`;
        // 强制一次 reflow 后弹簧滑入目标槽位
        void el.offsetHeight;
        el.style.transition = `transform ${FLIP_DURATION_MS}ms var(--glass-ease)`;
        el.style.transform = 'translate3d(0, 0, 0) scale(1)';
      } else {
        el.style.transition = prevTransition;
        el.style.transform = prevTransform;
      }
    }

    restingRectsRef.current = nextResting;
    prevRectsRef.current = new Map();
    settlingIdRef.current = null;
  }, [orderKey]);

  const stopAutoScroll = useCallback(() => {
    if (scrollRafRef.current !== null) {
      cancelAnimationFrame(scrollRafRef.current);
      scrollRafRef.current = null;
    }
  }, []);

  const clearItemInlineStyles = useCallback(() => {
    for (const el of itemRefs.current.values()) {
      el.style.transition = '';
      el.style.transform = '';
    }
  }, []);

  useEffect(
    () => () => {
      stopAutoScroll();
      if (settleTimerRef.current !== null) {
        window.clearTimeout(settleTimerRef.current);
      }
      document.body.style.userSelect = '';
      document.body.style.cursor = '';
    },
    [stopAutoScroll],
  );

  // 根据静止布局坐标做防抖动命中检测（不受正在进行中的 FLIP 动画干扰）
  const evaluateLiveMove = useCallback(
    (clientX: number, clientY: number, moveDirY: number) => {
      const meta = dragMetaRef.current;
      const board = boardRef.current;
      if (!meta || !meta.activated || !board) return;

      const scrollDelta = (scrollHostRef.current?.scrollTop ?? 0) - restingScrollTopRef.current;

      // 实时刷新被拖卡片位置（紧贴指针 + 微量液态横向阻尼）
      const activeResting = restingRectsRef.current.get(meta.connId);
      const dx = Math.max(-18, Math.min(18, (clientX - meta.startX) * 0.16));
      const dy = activeResting
        ? clientY - meta.grabOffsetY - (activeResting.top - scrollDelta)
        : clientY - meta.startY;

      const activeEl = itemRefs.current.get(meta.connId);
      if (activeEl) {
        activeEl.style.transition = 'none';
        activeEl.style.transform = `translate3d(${dx.toFixed(1)}px, ${dy.toFixed(1)}px, 0) scale(1.018)`;
      }

      // 1. 检测「新建档位」区域（顶部新 P0 / 梯队间隙 / 底部拆分坞）
      let hoveredNewTier: number | null = null;
      if (latestRef.current.tierMode) {
        const zones = board.querySelectorAll<HTMLElement>('[data-drop-new-tier]');
        for (const zone of zones) {
          const rect = zone.getBoundingClientRect();
          if (rect.width === 0 || rect.height === 0) continue;
          const padY = Number(zone.dataset.dropNewTierPad ?? 6);
          if (
            clientY >= rect.top - padY &&
            clientY <= rect.bottom + padY &&
            clientX >= rect.left - 24 &&
            clientX <= rect.right + 24
          ) {
            const idx = Number(zone.dataset.dropNewTier);
            if (Number.isFinite(idx)) {
              hoveredNewTier = idx;
              break;
            }
          }
        }
      }

      setDragVisual((prev) =>
        prev && prev.connId === meta.connId
          ? { ...prev, dx, dy, hoveredNewTier }
          : { connId: meta.connId, dx, dy, settling: false, hoveredNewTier },
      );

      // 冷却窗口避免不等高卡片在临界点反复震荡
      const now = performance.now();
      if (now - meta.lastSwapAt < SWAP_COOLDOWN_MS) return;

      // 悬停在「新建档位」投放区时不触发通道穿插交换，松手即按该档位落位
      if (hoveredNewTier !== null) return;

      // 2. 检测与相邻通道的实时液态穿插交换
      const current = latestRef.current.displayedChannels;
      const ordered = latestRef.current.tierMode
        ? buildChannelPriorityBuckets(current).flatMap((b) => b.channels)
        : current;
      const activeIdx = ordered.findIndex((c) => c.connId === meta.connId);
      if (activeIdx < 0) return;

      let nextTarget: ChannelDropTarget | null = null;

      for (let i = 0; i < ordered.length; i += 1) {
        const candidate = ordered[i]!;
        if (candidate.connId === meta.connId) continue;
        const r = restingRectsRef.current.get(candidate.connId);
        if (!r) continue;
        const top = r.top - scrollDelta;
        const bottom = r.bottom - scrollDelta;
        const midY = r.midY - scrollDelta;

        // 指针向下移动：越过下方卡片中线即让位
        if (i > activeIdx && moveDirY >= 0 && clientY > midY && clientY <= bottom + 24) {
          nextTarget = { kind: 'channel', connId: candidate.connId, position: 'after' };
          break;
        }
        // 指针向上移动：越过上方卡片中线即让位
        if (i < activeIdx && moveDirY <= 0 && clientY < midY && clientY >= top - 24) {
          nextTarget = { kind: 'channel', connId: candidate.connId, position: 'before' };
          break;
        }
      }

      if (!nextTarget) return;

      const nextList = applyChannelPriorityDrop(current, meta.connId, nextTarget, {
        tierMode: latestRef.current.tierMode,
      });
      if (!sameChannelOrder(current, nextList)) {
        meta.lastSwapAt = now;
        capturePreFlipRects();
        setPreviewChannels(nextList);
      }
    },
    [capturePreFlipRects],
  );

  const startCardDrag = useCallback(
    (e: ReactPointerEvent<HTMLDivElement>, connId: string) => {
      if (!canDrag || e.button !== 0 || isInteractiveControl(e.target)) return;
      if (settleTimerRef.current !== null) {
        window.clearTimeout(settleTimerRef.current);
        settleTimerRef.current = null;
        clearItemInlineStyles();
      }

      const cardEl = itemRefs.current.get(connId) ?? e.currentTarget;
      const rect = cardEl.getBoundingClientRect();
      const scrollHost = findScrollAncestor(boardRef.current);
      scrollHostRef.current = scrollHost;

      dragMetaRef.current = {
        connId,
        pointerId: e.pointerId,
        startX: e.clientX,
        startY: e.clientY,
        grabOffsetY: e.clientY - rect.top,
        lastClientX: e.clientX,
        lastClientY: e.clientY,
        lastSwapAt: 0,
        activated: false,
        initialChannels: latestRef.current.channels,
      };

      // 初始化静止坐标快照
      restingScrollTopRef.current = scrollHost?.scrollTop ?? 0;
      const initialRects = new Map<string, RestingRect>();
      for (const [id, el] of itemRefs.current.entries()) {
        const r = el.getBoundingClientRect();
        initialRects.set(id, {
          top: r.top,
          bottom: r.bottom,
          height: r.height,
          midY: r.top + r.height / 2,
          left: r.left,
          right: r.right,
        });
      }
      restingRectsRef.current = initialRects;

      const tickAutoScroll = () => {
        const meta = dragMetaRef.current;
        const host = scrollHostRef.current;
        if (!meta?.activated || !host) {
          scrollRafRef.current = null;
          return;
        }
        const hostRect = host.getBoundingClientRect();
        const edge = 52;
        const py = meta.lastClientY;
        let scrolled = false;
        if (py < hostRect.top + edge) {
          host.scrollTop -= Math.ceil(((hostRect.top + edge - py) / edge) * 9);
          scrolled = true;
        } else if (py > hostRect.bottom - edge) {
          host.scrollTop += Math.ceil(((py - (hostRect.bottom - edge)) / edge) * 9);
          scrolled = true;
        }
        if (scrolled) {
          evaluateLiveMove(meta.lastClientX, meta.lastClientY, 0);
        }
        scrollRafRef.current = requestAnimationFrame(tickAutoScroll);
      };

      const onPointerMove = (ev: PointerEvent) => {
        const meta = dragMetaRef.current;
        if (!meta || ev.pointerId !== meta.pointerId) return;

        const moveDirY = ev.clientY - meta.lastClientY;
        meta.lastClientX = ev.clientX;
        meta.lastClientY = ev.clientY;

        if (!meta.activated) {
          const dist = Math.hypot(ev.clientX - meta.startX, ev.clientY - meta.startY);
          if (dist < DRAG_THRESHOLD_PX) return;
          meta.activated = true;
          document.body.style.userSelect = 'none';
          document.body.style.cursor = 'grabbing';
          setPreviewChannels(latestRef.current.channels);
          setDragVisual({
            connId: meta.connId,
            dx: 0,
            dy: 0,
            settling: false,
            hoveredNewTier: null,
          });
          if (scrollHostRef.current && scrollRafRef.current === null) {
            scrollRafRef.current = requestAnimationFrame(tickAutoScroll);
          }
        }

        ev.preventDefault();
        evaluateLiveMove(ev.clientX, ev.clientY, moveDirY);
      };

      const finish = (commit: boolean) => {
        window.removeEventListener('pointermove', onPointerMove);
        window.removeEventListener('pointerup', onPointerUp);
        window.removeEventListener('pointercancel', onPointerCancel);
        window.removeEventListener('keydown', onKeyDown);
        stopAutoScroll();
        document.body.style.userSelect = '';
        document.body.style.cursor = '';

        const meta = dragMetaRef.current;
        if (!meta?.activated) {
          dragMetaRef.current = null;
          return;
        }

        const currentBoard = boardRef.current;
        let finalList = latestRef.current.displayedChannels;

        // 若松手时停在「新建档位」区域，应用新档位拆分/提拔
        if (commit && latestRef.current.tierMode && currentBoard) {
          const zones = currentBoard.querySelectorAll<HTMLElement>('[data-drop-new-tier]');
          for (const zone of zones) {
            const r = zone.getBoundingClientRect();
            const padY = Number(zone.dataset.dropNewTierPad ?? 6);
            if (
              meta.lastClientY >= r.top - padY &&
              meta.lastClientY <= r.bottom + padY &&
              meta.lastClientX >= r.left - 24 &&
              meta.lastClientX <= r.right + 24
            ) {
              const insertAtBucketIndex = Number(zone.dataset.dropNewTier);
              if (Number.isFinite(insertAtBucketIndex)) {
                finalList = applyChannelPriorityDrop(
                  finalList,
                  meta.connId,
                  { kind: 'new_tier', insertAtBucketIndex },
                  { tierMode: true },
                );
                break;
              }
            }
          }
        }

        const connIdToSettle = meta.connId;
        const origChannels = meta.initialChannels;
        dragMetaRef.current = null;

        const listChangedAtDrop = !sameChannelOrder(latestRef.current.displayedChannels, finalList);
        if (listChangedAtDrop || !commit) {
          settlingIdRef.current = connIdToSettle;
          capturePreFlipRects();
        }
        if (commit && !sameChannelOrder(origChannels, finalList)) {
          setPreviewChannels(finalList);
          latestRef.current.onReorder(finalList);
        } else if (!commit) {
          setPreviewChannels(null);
        }

        // 若已在拖拽中实时换位（松手不触发列表重排），让浮起卡片直接弹性归位
        if (!listChangedAtDrop && commit) {
          const activeEl = itemRefs.current.get(connIdToSettle);
          if (activeEl) {
            activeEl.style.transition = `transform ${SETTLE_DURATION_MS}ms var(--glass-ease), box-shadow ${SETTLE_DURATION_MS}ms ease`;
            activeEl.style.transform = 'translate3d(0, 0, 0) scale(1)';
          }
        }
        setDragVisual((prev) =>
          prev ? { ...prev, dx: 0, dy: 0, settling: true, hoveredNewTier: null } : null,
        );

        settleTimerRef.current = window.setTimeout(() => {
          settleTimerRef.current = null;
          clearItemInlineStyles();
          setPreviewChannels(null);
          setDragVisual(null);
        }, SETTLE_DURATION_MS);
      };

      const onPointerUp = (ev: PointerEvent) => {
        if (dragMetaRef.current && ev.pointerId !== dragMetaRef.current.pointerId) {
          return;
        }
        finish(true);
      };
      const onPointerCancel = () => finish(false);
      const onKeyDown = (ev: globalThis.KeyboardEvent) => {
        if (ev.key === 'Escape') {
          ev.preventDefault();
          finish(false);
        }
      };

      window.addEventListener('pointermove', onPointerMove, { passive: false });
      window.addEventListener('pointerup', onPointerUp);
      window.addEventListener('pointercancel', onPointerCancel);
      window.addEventListener('keydown', onKeyDown);
    },
    [canDrag, capturePreFlipRects, clearItemInlineStyles, evaluateLiveMove, stopAutoScroll],
  );

  const handleCardKeyDown = (
    e: KeyboardEvent<HTMLDivElement>,
    connId: string,
    bucketIndex: number,
  ) => {
    if (!canDrag || e.target !== e.currentTarget) return;
    if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
      e.preventDefault();
      capturePreFlipRects();
      const next =
        e.shiftKey && tierMode
          ? applyChannelPriorityDrop(
              channels,
              connId,
              {
                kind: 'new_tier',
                insertAtBucketIndex: e.key === 'ArrowUp' ? 0 : bucketIndex + 1,
              },
              { tierMode: true },
            )
          : moveChannelByStep(channels, connId, e.key === 'ArrowUp' ? 'up' : 'down', { tierMode });
      if (!sameChannelOrder(channels, next)) {
        onReorder(next);
      }
    }
  };

  const activeConnId = dragVisual && !dragVisual.settling ? dragVisual.connId : null;
  const activeBucketIndex = activeConnId
    ? buckets.findIndex((b) => b.channels.some((c) => c.connId === activeConnId))
    : -1;
  const activeBucketCount =
    activeBucketIndex >= 0 ? buckets[activeBucketIndex]!.channels.length : 0;

  const canPromoteToNewP0 =
    tierMode && activeConnId !== null && !(activeBucketIndex === 0 && activeBucketCount === 1);

  const canDemoteToBottomTier =
    tierMode &&
    !(activeConnId !== null && activeBucketIndex === buckets.length - 1 && activeBucketCount === 1);

  return (
    <div ref={boardRef} data-testid="route-channel-sortable-list" className="space-y-2">
      {/* 顶部定高条（32px）：静止时轻提示，拖动时原地变为「提升为新 P0」投放区（0px 跳动） */}
      {canDrag && (
        <div
          data-testid={canPromoteToNewP0 ? 'route-priority-new-layer-target' : undefined}
          data-drop-new-tier={canPromoteToNewP0 ? '0' : undefined}
          data-drop-new-tier-pad="8"
          className={cn(
            'flex min-h-8 items-center justify-between gap-2 rounded-control px-2.5 text-xs transition-all duration-150',
            canPromoteToNewP0
              ? dragVisual?.hoveredNewTier === 0
                ? 'border border-dashed border-primary bg-primary/18 font-medium text-primary-ink shadow-xs'
                : 'border border-dashed border-primary/40 bg-primary/6 text-primary-ink/90'
              : 'border border-transparent text-muted-foreground',
          )}
        >
          {canPromoteToNewP0 ? (
            <span className="mx-auto inline-flex items-center gap-1.5">
              <ArrowUpToLine className="size-3.5" />
              松手提升为新 P0（最高优先）
            </span>
          ) : (
            <>
              <span>
                {tierMode
                  ? '直接拖动通道卡片即可实时换位、跨梯队迁移，或拖至下方新建档位'
                  : '轮询模式忽略优先级 P，直接拖动通道卡片可调整轮转顺序'}
              </span>
              {!compact && tierMode && (
                <span className="hidden text-xs text-muted-foreground/80 sm:inline">
                  Esc 取消 · 聚焦卡片支持 ↑↓ / Shift+↑↓
                </span>
              )}
            </>
          )}
        </div>
      )}

      {/* 分梯队优先级容器 */}
      <div className="space-y-0">
        {buckets.map((bucket, bucketIndex) => {
          const isTopTier = bucketIndex === 0;
          const containsDragging =
            activeConnId !== null && bucket.channels.some((c) => c.connId === activeConnId);
          const showBetweenGap = bucketIndex < buckets.length - 1;
          const gapInsertIndex = bucketIndex + 1;
          const gapRedundant =
            activeConnId !== null &&
            activeBucketCount === 1 &&
            (activeBucketIndex === bucketIndex || activeBucketIndex === bucketIndex + 1);
          const gapHighlighted = dragVisual?.hoveredNewTier === gapInsertIndex;

          return (
            <Fragment key={`tier-card-${bucketIndex}`}>
              <div
                data-testid="route-priority-bucket-card"
                data-priority-tier={bucketIndex}
                className={cn(
                  'rounded-[18px] border p-2.5 transition-colors duration-200',
                  containsDragging
                    ? 'border-[var(--cb-primary)]/45 bg-[var(--cb-primary-soft)]/50'
                    : isTopTier && tierMode
                      ? 'border-[var(--cb-line-2)] bg-[var(--cb-surface)]'
                      : 'border-[var(--cb-line)] bg-[var(--cb-surface-2)]',
                )}
              >
                {tierMode && (
                  <div
                    data-testid="route-priority-bucket-header"
                    className="mb-2 flex items-center justify-between gap-2 px-1"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <Badge
                        variant={containsDragging || isTopTier ? 'tinted' : 'secondary'}
                        className={cn(
                          'h-5 px-2 font-mono text-xs leading-none font-semibold transition-all',
                          containsDragging && 'ring-1 ring-primary/50',
                        )}
                      >
                        P{bucketIndex}
                      </Badge>
                      <span className="truncate text-xs text-muted-foreground">
                        {tierSubtitle(bucketIndex)}
                      </span>
                    </div>
                    <span className="shrink-0 font-mono text-xs text-muted-foreground tabular-nums">
                      {bucket.channels.length} 条通道
                    </span>
                  </div>
                )}

                <div role="list" className="space-y-1.5">
                  {bucket.channels.map((ch) => {
                    const isDragging = activeConnId === ch.connId;
                    const isSettling =
                      dragVisual?.settling === true && dragVisual.connId === ch.connId;

                    return (
                      <div
                        key={ch.id ?? ch.connId}
                        ref={(el) => {
                          if (el) itemRefs.current.set(ch.connId, el);
                          else itemRefs.current.delete(ch.connId);
                        }}
                        role="listitem"
                        tabIndex={canDrag ? 0 : undefined}
                        aria-label={
                          tierMode
                            ? `通道 ${ch.connId}，当前 P${bucketIndex}，拖动或按方向键调整排序`
                            : `通道 ${ch.connId}，拖动或按方向键调整轮转顺序`
                        }
                        data-testid="route-channel-shell"
                        data-channel-conn={ch.connId}
                        data-priority-tier={bucketIndex}
                        data-dragging={isDragging ? 'true' : undefined}
                        onPointerDown={(e) => startCardDrag(e, ch.connId)}
                        onKeyDown={(e) => handleCardKeyDown(e, ch.connId, bucketIndex)}
                        className={cn(
                          'glass-focus relative rounded-xl select-none will-change-transform',
                          canDrag && 'cursor-grab active:cursor-grabbing',
                          isDragging &&
                            'z-40 shadow-[var(--cb-shadow-pop)] ring-1 ring-[var(--cb-primary)]/55',
                          isSettling && 'z-30',
                        )}
                      >
                        {renderChannel({
                          channel: ch,
                          bucketIndex,
                          isDragging,
                        })}
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* 梯队间隙：拖动经过时就地亮起「插入新档位」（0px 布局跳动） */}
              {showBetweenGap && (
                <div
                  data-testid={
                    tierMode && activeConnId && !gapRedundant
                      ? 'route-priority-new-layer-target'
                      : undefined
                  }
                  data-drop-new-tier={
                    tierMode && activeConnId && !gapRedundant ? String(gapInsertIndex) : undefined
                  }
                  data-drop-new-tier-pad="8"
                  className="relative flex h-3.5 items-center"
                >
                  {tierMode && activeConnId && !gapRedundant && (
                    <div className="flex w-full items-center gap-2">
                      <span
                        className={cn(
                          'h-px flex-1 border-t border-dashed transition-colors',
                          gapHighlighted ? 'border-primary' : 'border-separator/80',
                        )}
                      />
                      <span
                        className={cn(
                          'inline-flex items-center gap-1 rounded-badge border border-dashed px-2 py-0.5 text-xs leading-none font-medium transition-all',
                          gapHighlighted
                            ? 'scale-105 border-primary bg-primary/18 text-primary-ink shadow-xs'
                            : 'border-separator bg-background/80 text-muted-foreground',
                        )}
                      >
                        <Layers className="size-2.5" />
                        插入新档位
                      </span>
                      <span
                        className={cn(
                          'h-px flex-1 border-t border-dashed transition-colors',
                          gapHighlighted ? 'border-primary' : 'border-separator/80',
                        )}
                      />
                    </div>
                  )}
                </div>
              )}
            </Fragment>
          );
        })}
      </div>

      {/* 底部常驻新档位投放坞 */}
      {tierMode && canDrag && (
        <div
          data-testid="route-priority-new-layer-target"
          data-drop-new-tier={canDemoteToBottomTier ? String(buckets.length) : undefined}
          data-drop-new-tier-pad="10"
          className={cn(
            'flex items-center justify-center gap-1.5 rounded-control border border-dashed px-3 py-2 text-xs transition-all duration-150',
            !canDemoteToBottomTier
              ? 'border-separator/50 text-muted-foreground/50'
              : dragVisual?.hoveredNewTier === buckets.length
                ? 'border-primary bg-primary/18 font-medium text-primary-ink shadow-xs'
                : activeConnId
                  ? 'border-primary/45 bg-primary/6 text-primary-ink/90'
                  : 'border-separator/80 bg-fill-faint/40 text-muted-foreground',
          )}
        >
          <Plus className="size-3.5" />
          <span>
            {activeConnId && canDemoteToBottomTier
              ? `松手拆分到新档位 P${activeBucketCount === 1 ? buckets.length - 1 : buckets.length}`
              : `拖入此处拆分到更低优先级档位（新建 P${buckets.length}）`}
          </span>
        </div>
      )}
    </div>
  );
}
