import { useEffect, useMemo, useRef, useState } from 'react';
import { renderPiSvg, type PiState } from '../../../../../brand/pi';
import type { MountedPi } from '../../../../../brand/piDom';
import { cn } from '@/lib/utils';

export type { PiState };

export const PI_STATE_META: Record<
  PiState,
  { label: string; heading: string; note: string }
> = {
  idle: {
    label: '待命',
    heading: '准备好，等你的下一次请求。',
    note: '轻柔呼吸与眨眼，眼神会跟随你的指针。',
  },
  working: {
    label: '处理中',
    heading: '这次请求，正在认真处理。',
    note: '身体微倾轻摇，头顶浮现毛绒省略号。',
  },
  success: {
    label: '已完成',
    heading: '收到了，这次请求已完成。',
    note: '弯眼微笑回应，表示当前链路畅通无阻。',
  },
  warning: {
    label: '需留意',
    heading: '有些记录，值得你留意。',
    note: '歪头斜眼提示，头顶浮现琥珀色感叹号。',
  },
  error: {
    label: '请求失败',
    heading: '这次没有完成，一起看看原因。',
    note: '低头关切并亮起珊瑚红叉号，引导定位异常。',
  },
  unknown: {
    label: '状态未知',
    heading: '暂时看不到最新状态。',
    note: '歪头眨眼思考，头顶浮现薰衣草紫问号。',
  },
};

/**
 * Metapi 吉祥物 π（官网同款 3D 毛绒交互版）：
 * 始终启用 open-bot-avatar 的 fluffy 3D 毛绒材质、呼吸/眨眼/状态符号与指针眼神跟随；
 * 仅在显式传入 `still` 时绘制单帧静态毛绒。
 */
export function PiMascot({
  state = 'idle',
  size = 44,
  follow = true,
  still = false,
  hop = false,
  className,
}: {
  state?: PiState;
  size?: number;
  follow?: boolean;
  still?: boolean;
  hop?: boolean;
  className?: string;
}) {
  const hostRef = useRef<HTMLSpanElement>(null);
  const liveRef = useRef<MountedPi | undefined>(undefined);
  const latestRef = useRef({ state, follow, still });
  latestRef.current = { state, follow, still };
  const [ready, setReady] = useState(false);

  const staticSvg = useMemo(() => renderPiSvg(state, size), [state, size]);

  useEffect(() => {
    setReady(false);
    let disposed = false;
    let watcher: MutationObserver | undefined;

    void import('../../../../../brand/piDom')
      .then(({ mountPi }) => {
        const el = hostRef.current;
        if (disposed || !el) return;
        liveRef.current = mountPi(el, {
          state: latestRef.current.state,
          followPointer: latestRef.current.follow,
          still: latestRef.current.still,
        });
        const checkReady = () => {
          if (el.querySelector('canvas, svg, img')) setReady(true);
        };
        watcher = new MutationObserver(checkReady);
        watcher.observe(el, { childList: true, subtree: true });
        checkReady();
      })
      .catch(() => undefined);

    return () => {
      disposed = true;
      watcher?.disconnect();
      liveRef.current?.destroy();
      liveRef.current = undefined;
    };
  }, []);

  useEffect(() => {
    liveRef.current?.update({ state, followPointer: follow, still });
  }, [state, follow, still]);

  return (
    <span
      data-pi-state={state}
      style={{ width: size, height: size }}
      aria-hidden="true"
      className={cn(
        'relative inline-block shrink-0 select-none transition-transform duration-200 ease-out',
        hop && '-translate-y-1.5 scale-105',
        className,
      )}
    >
      <span
        className={cn(
          'absolute inset-0 block [&>*]:block [&>*]:size-full',
          ready && 'invisible',
        )}
        dangerouslySetInnerHTML={{ __html: staticSvg }}
      />
      <span
        ref={hostRef}
        className="absolute inset-0 block [&>*]:block [&>*]:size-full"
      />
    </span>
  );
}

/** 可点击打招呼的交互式 π 吉祥物按钮（常驻眼神跟随 + 点击欢呼状态切换） */
export function PiButton({
  state = 'idle',
  size = 44,
  label = '和 π 打个招呼',
  greeting = '嗨～',
  bubbleSide = 'top',
  className,
}: {
  state?: PiState;
  size?: number;
  label?: string;
  greeting?: string;
  bubbleSide?: 'top' | 'bottom' | 'right';
  className?: string;
}) {
  const [cheer, setCheer] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    },
    [],
  );

  const bubblePosition =
    bubbleSide === 'bottom'
      ? 'start-1/2 top-full mt-1.5 -translate-x-1/2'
      : bubbleSide === 'right'
        ? 'start-full top-1/2 ms-2 -translate-y-1/2'
        : 'start-1/2 -top-7 -translate-x-1/2';

  return (
    <button
      type="button"
      aria-label={label}
      onClick={() => {
        setCheer(true);
        if (timerRef.current !== null) window.clearTimeout(timerRef.current);
        timerRef.current = window.setTimeout(() => {
          setCheer(false);
          timerRef.current = null;
        }, 1800);
      }}
      className={cn(
        'glass-focus relative inline-flex shrink-0 cursor-pointer items-center justify-center rounded-xl transition-transform duration-200 ease-out hover:scale-105 hover:-rotate-2 active:scale-95',
        className,
      )}
    >
      <PiMascot
        state={cheer ? 'success' : state}
        size={size}
        follow
        hop={cheer}
      />
      {cheer && (
        <span
          className={cn(
            'cb-float pointer-events-none absolute z-20 rounded-full px-2.5 py-0.5 text-xs font-semibold whitespace-nowrap text-[var(--cb-text)]',
            bubblePosition,
          )}
        >
          {greeting}
        </span>
      )}
    </button>
  );
}
