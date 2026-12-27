import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from 'react';
import { ArrowDownToLine, ArrowUpToLine } from 'lucide-react';
import {
  applyChannelPriorityDrop,
  buildChannelPriorityBuckets,
  moveChannelByStep,
  moveChannelToTier,
  type ChannelDropTarget,
  type ChannelPriorityBucket,
  type RouteChannel,
  type Strategy,
} from './routePresentation';
import { cn } from '@/lib/utils';

const DRAG_THRESHOLD_PX = 5;
const FLIP_DURATION_MS = 280;
const SWAP_COOLDOWN_MS = 110;
const SETTLE_DURATION_MS = 260;

function isInteractiveControl(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement) || target.closest('[data-drag-through]')) return false;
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

interface TierRenderContext {
  /** 拖动时是拖到一半的样子。 */
  buckets: readonly ChannelPriorityBucket[];
  /** 在第几档，从 0 开始。 */
  bucketIndex: number;
  /** 正在拖哪一条通道。 */
  dragging: string | null;
}

export interface ChannelDragRenderContext extends TierRenderContext {
  channel: RouteChannel;
  /** 移到某一档，焦点留在这条通道的档位按钮上。 */
  onTierChange: (tier: number) => void;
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
 * 通道按优先级分档，一档一档往下排。
 * - 按住一行里不是控件的地方就能拖，行跟着指针走，其余的行平滑让开；松手落位，Esc 放回原处。
 * - 拖的时候才出现“设为最优先”“新的一档”和“新建 P2”，盖在这时用不上的内容上面，不推动任何一行。
 * - 拖到某一档的标题或分流条上，就是放在那一档的最前面。
 * - 触屏上没有拖动，用通道菜单里的优先级调整；键盘用上下方向键。
 */
export function ChannelPriorityBoard({
  channels,
  strategy,
  locked = false,
  nameOf,
  onReorder,
  renderTier,
  renderChannel,
}: {
  channels: RouteChannel[];
  strategy: Strategy;
  /** 合并路由的通道在来源路由里维护，这里只展示。 */
  locked?: boolean;
  nameOf: (channel: RouteChannel) => string;
  onReorder: (nextChannels: RouteChannel[]) => void;
  /** 一档开头的标题和分流条。 */
  renderTier: (ctx: TierRenderContext) => ReactNode;
  renderChannel: (ctx: ChannelDragRenderContext) => ReactNode;
}) {
  const boardRef = useRef<HTMLDivElement>(null);
  const itemRefs = useRef(new Map<string, HTMLDivElement>());
  /** 每一档的开头，行让开的时候跟着一起滑。 */
  const headRefs = useRef(new Map<string, HTMLDivElement>());
  const prevRectsRef = useRef(new Map<string, { left: number; top: number }>());
  const restingRectsRef = useRef(new Map<string, RestingRect>());
  const restingScrollTopRef = useRef(0);
  const scrollHostRef = useRef<HTMLElement | null>(null);
  const settlingIdRef = useRef<string | null>(null);
  // 换档后通道会重新挂载，记下要把焦点放回哪里。
  const refocusRef = useRef<{ connId: string; menu: boolean } | null>(null);
  const [announcement, setAnnouncement] = useState('');

  // 拖拽中的实时预览列表：松手后一次性提交，Esc 可一键无损还原
  const [previewChannels, setPreviewChannels] = useState<RouteChannel[] | null>(null);
  const [dragVisual, setDragVisual] = useState<ActiveDragVisual | null>(null);

  const displayedChannels = previewChannels ?? channels;
  const orderKey = displayedChannels.map((c) => `${c.connId}:${c.priority ?? 0}`).join('|');
  // 轮询总是选最久没用过的通道，稳定优先总是选成功率高的站点，都不看优先级，不分档也不提供拖动。
  const tierMode = strategy === 'weighted';
  const canDrag = !locked && tierMode && displayedChannels.length > 1;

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
    onReorder,
  });
  latestRef.current = { channels, displayedChannels, onReorder };

  const settleTimerRef = useRef<number | null>(null);
  const scrollRafRef = useRef<number | null>(null);

  const capturePreFlipRects = useCallback(() => {
    const map = new Map<string, { left: number; top: number }>();
    for (const [id, el] of [...itemRefs.current, ...headRefs.current]) {
      const r = el.getBoundingClientRect();
      map.set(id, { left: r.left, top: r.top });
    }
    prevRectsRef.current = map;
  }, []);

  // 放在 FLIP 之前，滚动到焦点时用的是通道的最终位置。
  useLayoutEffect(() => {
    const target = refocusRef.current;
    refocusRef.current = null;
    const item = target && itemRefs.current.get(target.connId);
    if (!item) return;
    const menu = target.menu ? item.querySelector<HTMLElement>('[data-tier-menu]') : null;
    (menu ?? item).focus();
  }, [orderKey]);

  // 仅在通道排序/档位变化或卡片拖拽中执行 FLIP 测量，避免滑块调节权重时触发同步重排
  useLayoutEffect(() => {
    const activeId = dragMetaRef.current?.activated ? dragMetaRef.current.connId : null;
    const settlingId = settlingIdRef.current;
    const prevRects = prevRectsRef.current;
    if (!activeId && !settlingId && prevRects.size === 0) return;
    const nextResting = new Map<string, RestingRect>();
    const scrollHost = scrollHostRef.current;
    restingScrollTopRef.current = scrollHost?.scrollTop ?? 0;

    for (const [id, el] of [...itemRefs.current, ...headRefs.current]) {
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
    for (const el of [...itemRefs.current.values(), ...headRefs.current.values()]) {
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
      for (const zone of board.querySelectorAll<HTMLElement>('[data-drop-new-tier]')) {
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
      const ordered = buildChannelPriorityBuckets(current).flatMap((b) => b.channels);
      const activeIdx = ordered.findIndex((c) => c.connId === meta.connId);
      if (activeIdx < 0) return;

      let nextTarget: ChannelDropTarget | null = null;

      // 停在某一档的标题或分流条上，就是放在这一档的最前面。
      const active = ordered[activeIdx]!;
      for (const head of board.querySelectorAll<HTMLElement>('[data-tier-head]')) {
        const rect = head.getBoundingClientRect();
        if (clientY < rect.top || clientY > rect.bottom) continue;
        const bucket = buildChannelPriorityBuckets(current)[Number(head.dataset.tierHead)];
        const first = bucket?.channels[0];
        if (first && first.connId !== meta.connId && !(moveDirY > 0 && bucket.priority === active.priority))
          nextTarget = { kind: 'channel', connId: first.connId, position: 'before' };
        break;
      }

      for (let i = 0; !nextTarget && i < ordered.length; i += 1) {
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
        // 从下一档往上拖，先到上一档的最后一条后面。
        if (i < activeIdx && moveDirY <= 0 && candidate.priority !== active.priority && clientY <= bottom && clientY >= midY) {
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

      const nextList = applyChannelPriorityDrop(current, meta.connId, nextTarget);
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
      if (!canDrag || e.pointerType === 'touch' || e.button !== 0 || isInteractiveControl(e.target)) return;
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
        window.removeEventListener('keydown', onKeyDown, { capture: true });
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
        if (commit && currentBoard) {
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
                finalList = applyChannelPriorityDrop(finalList, meta.connId, {
                  kind: 'new_tier',
                  insertAtBucketIndex,
                });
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
          // 只取消拖动，不让外层的抽屉也收到。
          ev.preventDefault();
          ev.stopPropagation();
          finish(false);
        }
      };

      window.addEventListener('pointermove', onPointerMove, { passive: false });
      window.addEventListener('pointerup', onPointerUp);
      window.addEventListener('pointercancel', onPointerCancel);
      window.addEventListener('keydown', onKeyDown, { capture: true });
    },
    [canDrag, capturePreFlipRects, clearItemInlineStyles, evaluateLiveMove, stopAutoScroll],
  );

  const moveChannel = (connId: string, next: RouteChannel[], menu: boolean) => {
    if (sameChannelOrder(channels, next)) return;
    capturePreFlipRects();
    refocusRef.current = { connId, menu };
    const tiers = buildChannelPriorityBuckets(next);
    const tier = tiers.findIndex((item) => item.channels.some((channel) => channel.connId === connId));
    const index = tiers[tier]!.channels.findIndex((channel) => channel.connId === connId);
    setAnnouncement(`${nameOf(tiers[tier]!.channels[index]!)} 已移到 P${tier} 第 ${index + 1} 条`);
    onReorder(next);
  };

  const handleCardKeyDown = (
    e: KeyboardEvent<HTMLDivElement>,
    connId: string,
    bucketIndex: number,
  ) => {
    if (!canDrag || e.target !== e.currentTarget) return;
    if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
      e.preventDefault();
      const next =
        e.shiftKey
          ? applyChannelPriorityDrop(channels, connId, {
              kind: 'new_tier',
              insertAtBucketIndex: e.key === 'ArrowUp' ? 0 : bucketIndex + 1,
            })
          : moveChannelByStep(channels, connId, e.key === 'ArrowUp' ? 'up' : 'down');
      moveChannel(connId, next, false);
    }
  };

  const activeConnId = dragVisual && !dragVisual.settling ? dragVisual.connId : null;
  const activeBucketIndex = activeConnId
    ? buckets.findIndex((b) => b.channels.some((c) => c.connId === activeConnId))
    : -1;
  const activeBucketCount =
    activeBucketIndex >= 0 ? buckets[activeBucketIndex]!.channels.length : 0;

  const canPromoteToNewP0 =
    activeConnId !== null && !(activeBucketIndex === 0 && activeBucketCount === 1);

  const canDemoteToBottomTier =
    activeConnId !== null &&
    !(activeBucketIndex === buckets.length - 1 && activeBucketCount === 1);

  return (
    <div ref={boardRef} data-testid="route-channel-sortable-list" className="relative grid gap-7">
      <span role="status" className="sr-only">
        {announcement}
      </span>
      {canPromoteToNewP0 && (
        <NewTier at={0} pad={6} over={dragVisual?.hoveredNewTier === 0} className="-top-1.5 h-8">
          <ArrowUpToLine className="size-3.5" />
          拖到这里，设为最优先
        </NewTier>
      )}
      {buckets.map((bucket, bucketIndex) => {
        const gapInsertIndex = bucketIndex + 1;
        const gapRedundant =
          activeBucketCount === 1 &&
          (activeBucketIndex === bucketIndex || activeBucketIndex === bucketIndex + 1);
        return (
          <div
            key={`tier-${bucketIndex}`}
            data-testid="route-priority-bucket-card"
            data-priority-tier={bucketIndex}
            className="relative"
          >
            <div
              ref={(el) => {
                const id = `tier:${bucketIndex}`;
                if (el) headRefs.current.set(id, el);
                else headRefs.current.delete(id);
              }}
              data-tier-head={bucketIndex}
              data-testid="route-priority-bucket-header"
              className="pb-1.5"
            >
              {renderTier({ buckets, bucketIndex, dragging: activeConnId })}
            </div>
            <div role="list">
              {bucket.channels.map((ch, index) => {
                const isDragging = activeConnId === ch.connId;
                const isSettling = dragVisual?.settling === true && dragVisual.connId === ch.connId;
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
                        ? `${nameOf(ch)}，P${bucketIndex} 第 ${index + 1} 条${canDrag ? '，按上下方向键调整顺序' : ''}`
                        : nameOf(ch)
                    }
                    data-testid="route-channel-shell"
                    data-channel-conn={ch.connId}
                    data-priority-tier={bucketIndex}
                    data-dragging={isDragging ? 'true' : undefined}
                    onPointerDown={(e) => startCardDrag(e, ch.connId)}
                    onKeyDown={(e) => handleCardKeyDown(e, ch.connId, bucketIndex)}
                    className={cn(
                      'group/shell relative -mx-3 rounded-[14px] outline-none select-none focus-visible:ring-2 focus-visible:ring-ring',
                      isDragging && 'z-40 cursor-grabbing bg-[var(--cb-float)] shadow-[var(--cb-shadow-pop)]',
                      isSettling && 'z-30',
                    )}
                  >
                    {renderChannel({
                      channel: ch,
                      buckets,
                      bucketIndex,
                      dragging: activeConnId,
                      onTierChange: (tier) =>
                        moveChannel(ch.connId, moveChannelToTier(channels, ch.connId, tier), true),
                    })}
                  </div>
                );
              })}
            </div>
            {/* 两档之间本来就空着一段，拖动时写上“新的一档”。 */}
            {activeConnId && !gapRedundant && bucketIndex < buckets.length - 1 && (
              <NewTier
                at={gapInsertIndex}
                pad={2}
                over={dragVisual?.hoveredNewTier === gapInsertIndex}
                className="top-full mt-1 h-5"
              >
                新的一档
              </NewTier>
            )}
          </div>
        );
      })}
      {canDemoteToBottomTier && (
        <NewTier
          at={buckets.length}
          pad={12}
          over={dragVisual?.hoveredNewTier === buckets.length}
          className="top-full mt-1.5 h-11"
        >
          <ArrowDownToLine className="size-3.5" />
          {`拖到这里，新建 P${activeBucketCount === 1 ? buckets.length - 1 : buckets.length}`}
        </NewTier>
      )}
    </div>
  );
}

/** 拖动时才有的投放区，盖在原来的内容上面。 */
function NewTier({
  at,
  pad,
  over,
  className,
  children,
}: {
  /** 新的一档排第几。 */
  at: number;
  /** 上下多出多少像素也算投放在这里。 */
  pad: number;
  over: boolean;
  className: string;
  children: ReactNode;
}) {
  return (
    <div
      data-testid="route-priority-new-layer-target"
      data-drop-new-tier={at}
      data-drop-new-tier-pad={pad}
      className={cn(
        'cb-drop absolute -inset-x-3 z-20 flex items-center justify-center gap-1.5 rounded-[14px] text-xs font-medium',
        className,
      )}
      data-over={over || undefined}
    >
      {children}
    </div>
  );
}
