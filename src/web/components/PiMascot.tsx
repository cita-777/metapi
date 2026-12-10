import { useEffect, useRef, useState } from "react";
import type { PiState } from "../../brand/pi.js";
import type { MountedPi } from "../../brand/piDom.js";
import { tr } from "../i18n.js";

export type PiPresentation = {
  state: PiState;
  label: string;
  detail: string;
  observedAt?: string;
};

export function PiMascot({ state = "idle" }: { state?: PiState }) {
  const host = useRef<HTMLDivElement>(null);
  const avatar = useRef<MountedPi | null>(null);
  const latestState = useRef(state);
  latestState.current = state;
  const [ready, setReady] = useState(false);
  useEffect(() => {
    let disposed = false;
    void import("../../brand/piDom.js")
      .then(({ mountPi }) => {
        if (disposed || !host.current) return;
        avatar.current = mountPi(host.current, { state: latestState.current });
        setReady(true);
      })
      .catch(() => {
        /* 静态图标继续提供品牌识别；状态文字始终可见。 */
      });
    return () => {
      disposed = true;
      avatar.current?.destroy();
      avatar.current = null;
    };
  }, []);
  useEffect(() => {
    avatar.current?.update({ state });
  }, [state]);
  return (
    <div className="pi-mascot" aria-hidden="true">
      {!ready && <img src="/logo.svg" alt="" width="64" height="64" />}
      <div ref={host} className="pi-mascot-renderer" />
    </div>
  );
}

export function PiStatus({ state, label, detail, observedAt }: PiPresentation) {
  const observedTime = observedAt ? Date.parse(observedAt) : NaN;
  return (
    <div className="pi-status" data-pi-state={state}>
      <PiMascot state={state} />
      <div
        className="pi-status-copy"
        role="status"
        aria-live="polite"
        aria-atomic="true"
      >
        <strong>{tr(label)}</strong>
        <span>{tr(detail)}</span>
      </div>
      {Number.isFinite(observedTime) && (
        <time className="pi-status-time" dateTime={observedAt}>
          {tr("快照时间")}：{new Date(observedTime).toLocaleTimeString()}
        </time>
      )}
    </div>
  );
}
