import { useEffect, useMemo, useRef, useState } from 'react';
import { renderPiSvg, type PiState } from '../../../../../brand/pi';
import type { MountedPi } from '../../../../../brand/piDom';
import { cn } from '@/lib/utils';

export type { PiState };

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
