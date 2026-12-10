import { mountAvatar, type MountedAvatar } from "open-bot-avatar/dom";
import { fluffy } from "open-bot-avatar/materials/fluffy";
import {
  PI_COLOR,
  PI_DEFINITION,
  PI_EYE_COLOR,
  PI_STATES,
  renderPiSvg,
  renderPiStateMark,
  getPiStateMark,
  type PiState,
} from "./pi";

export type PiOptions = {
  state?: PiState;
  followPointer?: boolean;
  still?: boolean;
};
export type MountedPi = { update(options: PiOptions): void; destroy(): void };

/** 只负责展示，不读取 API 或业务状态；浏览器入口按需加载。 */
export function mountPi(host: HTMLElement, initial: PiOptions = {}): MountedPi {
  let options = initial;
  let avatar: MountedAvatar | undefined;
  let markAvatar: MountedAvatar | undefined;
  let markState: PiState | undefined;
  let destroyed = false;
  const frame = host.ownerDocument.createElement("div");
  // 多留 50% 光栅分辨率再缩回显示尺寸，避免旋转、回弹时插值抹平细绒。
  // 上游仍按真实 clientWidth × devicePixelRatio 绘制，不改全局 DPR。
  frame.style.cssText = "width:150%;height:150%;position:relative;transform:scale(0.6666666667);transform-origin:top left";
  const body = host.ownerDocument.createElement("div");
  body.style.cssText = "width:100%;height:100%;position:relative";
  const mark = host.ownerDocument.createElement("div");
  mark.style.cssText = "position:absolute;left:67%;top:-1%;width:34%;height:34%;pointer-events:none";
  mark.setAttribute("aria-hidden", "true");
  frame.replaceChildren(body, mark);
  host.replaceChildren(frame);
  const updateMark = () => {
    const nextState = options.state ?? "idle";
    const nextStill = options.still ?? false;
    if (markState === nextState) {
      markAvatar?.update({ still: nextStill });
      return;
    }
    markAvatar?.destroy();
    markAvatar = undefined;
    markState = nextState;
    mark.replaceChildren();
    mark.style.top = nextState === "working" ? "-9%" : "-1%";
    const symbol = getPiStateMark(nextState);
    mark.hidden = !symbol;
    if (!symbol) return;
    try {
      markAvatar = mountAvatar(mark, {
        definition: PI_DEFINITION, color: symbol.color, material: fluffy,
        depth: 6, state: symbol.pose, followPointer: false,
        still: nextStill,
        reducedMotion: "system", label: "",
      });
    } catch {
      mark.innerHTML = renderPiStateMark(nextState);
    }
  };
  updateMark();
  const fallback = () => {
    body.innerHTML = renderPiSvg(options.state);
    const svg = body.querySelector("svg");
    svg?.setAttribute("aria-hidden", "true");
  };
  try {
    avatar = mountAvatar(body, {
      definition: PI_DEFINITION,
      color: PI_COLOR,
      eyeColor: PI_EYE_COLOR,
      material: fluffy,
      depth: 6,
      state: PI_STATES[options.state ?? "idle"],
      followPointer: options.followPointer ?? false,
      still: options.still ?? false,
      reducedMotion: "system",
      label: "",
    });
  } catch {
    fallback();
  }
  return {
    update(next) {
      if (destroyed) return;
      options = { ...options, ...next };
      updateMark();
      if (avatar) {
        avatar.update({
          state: PI_STATES[options.state ?? "idle"],
          followPointer: options.followPointer ?? false,
          still: options.still ?? false,
        });
      } else fallback();
    },
    destroy() {
      if (destroyed) return;
      destroyed = true;
      markAvatar?.destroy();
      avatar?.destroy();
      host.replaceChildren();
    },
  };
}
