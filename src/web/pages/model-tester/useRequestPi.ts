import { useCallback, useEffect, useRef, useState } from "react";
import type { PiPresentation } from "../../components/PiMascot.js";

const IDLE: PiPresentation = {
  state: "idle",
  label: "等待请求",
  detail: "准备好，等你的下一次请求。",
};
export const REQUEST_PI_WORKING: PiPresentation = {
  state: "working",
  label: "正在处理请求",
  detail: "当前请求仍在执行，请稍候。",
};
export const REQUEST_PI_SUCCESS: PiPresentation = {
  state: "success",
  label: "本次请求已完成",
  detail: "已收到本次请求的完成结果。",
};
export const REQUEST_PI_STOPPED: PiPresentation = {
  state: "idle",
  label: "已停止",
  detail: "你已停止本次生成，可以修改内容后再试。",
};
export const REQUEST_PI_INCOMPLETE: PiPresentation = {
  state: "warning",
  label: "回复已结束，需留意",
  detail: "已收到内容，但未收到上游的完成信号。",
};

/** 只接受当前请求的明确结果，历史消息与 sending=false 都不会触发成功。 */
export function useRequestPi() {
  const [presentation, setPresentation] = useState<PiPresentation>(IDLE);
  const generation = useRef(0);
  const mounted = useRef(true);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const clearTimer = useCallback(() => {
    clearTimeout(timer.current);
    timer.current = undefined;
  }, []);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      generation.current += 1;
      clearTimer();
    };
  }, [clearTimer]);
  const reset = useCallback(
    (next: PiPresentation = IDLE) => {
      generation.current += 1;
      clearTimer();
      if (mounted.current) setPresentation(next);
    },
    [clearTimer],
  );
  const begin = useCallback(() => {
    const current = ++generation.current;
    const isCurrent = () => mounted.current && current === generation.current;
    clearTimer();
    if (mounted.current) setPresentation(REQUEST_PI_WORKING);
    const report = (next: PiPresentation) => {
      if (!isCurrent()) return;
      clearTimer();
      setPresentation(next);
      if (next.state === "success") {
        timer.current = setTimeout(() => {
          if (isCurrent())
            setPresentation(IDLE);
        }, 2_000);
      }
    };
    return Object.assign(report, { isCurrent });
  }, [clearTimer]);
  return { presentation, begin, reset };
}
