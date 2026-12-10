import {
  renderAvatarSvg,
  type AvatarDefinition,
  type AvatarMark,
  type MarkPart,
  type AvatarStateDefinition,
} from "open-bot-avatar";

export type PiState =
  | "idle"
  | "working"
  | "success"
  | "warning"
  | "error"
  | "unknown";
export const PI_COLOR = "#168bd0";
export const PI_EYE_COLOR = "#10293f";

/** 官网、管理端和生成图标共用这一份轮廓。 */
export const PI_DEFINITION: AvatarDefinition = {
  version: 1,
  id: "metapi-pi",
  name: "Metapi 毛绒 π",
  body: {
    path: "M 12 30 C 14 20 25 17 40 18 L 73 18 C 81 18 86 15 89 12 C 94 17 93 28 86 33 C 82 36 76 36 70 36 L 68 66 C 67 77 71 82 78 80 C 81 79 83 77 85 73 C 88 81 84 89 76 91 C 63 94 53 87 53 74 L 55 37 L 39 37 C 38 54 36 74 30 86 C 27 93 17 92 15 85 C 13 79 18 69 21 58 L 26 36 C 19 36 15 38 11 41 C 8 38 9 34 12 30 Z",
  },
  eyes: { x: 52, y: 27, spacing: 12, scale: 0.67 },
};

// 一次动作后留出停顿；平方正弦让起落速度连续，避免循环接缝抽动。
function motionPulse(time: number, period: number, duration: number, delay = 0) {
  const elapsed = ((time - delay) % period + period) % period;
  return elapsed < duration ? Math.sin(Math.PI * elapsed / duration) ** 2 : 0;
}

// 上游内置 thinking/blocked 会替换身体；自定义状态始终保留 π。
export const PI_STATES: Record<PiState, AvatarStateDefinition> = {
  idle: {
    id: "pi-idle",
    pose: (ctx) => ({
      ...ctx.rest(1.1),
      sx: 1 - 0.016 * ctx.wave(3.6),
      sy: 1 + 0.022 * ctx.wave(3.6),
      roll: 3.4 * ctx.wave(5.2, 0.4),
      lift: -0.8 * ctx.live * (1 + ctx.wave(3.6, -Math.PI / 2)),
      ribbons: 0,
    }),
  },
  working: {
    id: "pi-working",
    pose: (ctx) => ({
      ...ctx.rest(0.85),
      sx: 1.02 + 0.018 * ctx.wave(1.5),
      sy: 0.96 - 0.024 * ctx.wave(1.5),
      roll: -3 + 3.2 * ctx.wave(2.8),
      pitch: ctx.base.pitch + 0.045 * ctx.wave(1.5, 0.6),
      lift: -1.4 * ctx.live * (1 + ctx.wave(1.5, -Math.PI / 2)),
      gazeX: 0.8 * ctx.wave(2.4),
      gazeY: 0.3 + 0.12 * ctx.wave(1.5),
      eyes: { arc: 0, slit: 0.55 },
      ribbons: 0,
    }),
  },
  success: {
    id: "pi-success",
    pose: (ctx) => {
      const age = ctx.stateAge ?? ctx.t;
      const crouch = ctx.live * motionPulse(age, 4.8, 0.24);
      const hop = ctx.live * motionPulse(age, 4.8, 0.68, 0.2);
      const land = ctx.live * motionPulse(age, 4.8, 0.3, 0.8);
      const bounce = ctx.live * motionPulse(age, 4.8, 0.5, 1.06);
      return {
        ...ctx.rest(1.15),
        sx: 1 + 0.045 * crouch + 0.035 * land - 0.025 * hop,
        sy: 1 - 0.055 * crouch - 0.045 * land + 0.045 * hop,
        roll: 2.4 * ctx.wave(4.8) - 4 * hop + 2 * bounce,
        lift: -5 * hop - 2 * bounce,
        eyes: { arc: 1, slit: 0 },
        ribbons: 0,
      };
    },
  },
  warning: {
    id: "pi-warning",
    pose: (ctx) => {
      const peek = ctx.live * motionPulse(ctx.t, 3.8, 1.15);
      return {
        ...ctx.rest(1.25),
        sx: 0.98 - 0.015 * peek,
        sy: 1.03 + 0.025 * peek,
        lift: -2.4 * peek,
        roll: -13 + 2.2 * ctx.wave(3.8) - 2 * peek,
        pitch: ctx.base.pitch + 0.045 * peek,
        gazeX: -0.7 + 0.2 * peek,
        gazeY: -0.35 - 0.15 * peek,
        squintL: 0,
        squintR: 1 - 0.15 * peek,
        ribbons: 0,
      };
    },
  },
  error: {
    id: "pi-error",
    pose: (ctx) => {
      const shake = ctx.live * motionPulse(ctx.t, 4.6, 1.1) * ctx.wave(0.32);
      const sigh = ctx.live * motionPulse(ctx.t, 4.6, 1.8, 1.4);
      return {
        ...ctx.rest(1.5),
        sx: 1.03 - 0.012 * sigh,
        sy: 0.93 + 0.025 * sigh,
        lift: 3 - 1.2 * sigh,
        roll: 7 + 3 * shake,
        yaw: ctx.base.yaw + 0.08 * shake,
        pitch: -0.12 + 0.035 * sigh,
        gazeY: 0.8,
        eyes: { arc: 0, slit: 1 },
        ribbons: 0,
      };
    },
  },
  unknown: {
    id: "pi-unknown",
    pose: (ctx) => ({
      ...ctx.rest(1.3),
      sx: 1 - 0.012 * ctx.wave(4.2),
      sy: 1 + 0.018 * ctx.wave(4.2),
      roll: 13 + 3.5 * ctx.wave(4.2),
      yaw: ctx.base.yaw + 0.1 * ctx.wave(5.4),
      lift: -0.7 * ctx.live * (1 + ctx.wave(4.2)),
      gazeX: 0.55 + 0.2 * ctx.wave(5.4),
      gazeY: -0.8 + 0.12 * ctx.wave(4.2),
      blink: 0.65 + 0.2 * ctx.live * motionPulse(ctx.t, 5.2, 0.28),
      ribbons: 0,
    }),
  },
};

type PiMarkedState = Exclude<PiState, "idle" | "success">;

const circlePath = (radius: number) =>
  `M${radius} 0A${radius} ${radius} 0 1 1 ${-radius} 0A${radius} ${radius} 0 1 1 ${radius} 0Z`;
const capsulePath = (width: number, height: number) => {
  const r = width / 2, y = height / 2 - r;
  return `M${-r} ${-y}A${r} ${r} 0 0 1 ${r} ${-y}L${r} ${y}A${r} ${r} 0 0 1 ${-r} ${y}Z`;
};
const dot = (x: number, y: number, radius: number): MarkPart => ({
  shape: `pi-dot-${radius}`, d: circlePath(radius),
  box: { x: -radius, y: -radius, w: radius * 2, h: radius * 2 },
  x, y, turn: 0, scale: 1, round: true,
});

/** 独立的毛绒符号模型，无底板、描边或眼睛；与 π 使用同一材质。 */
const symbolParts: Record<PiMarkedState, MarkPart[]> = {
  working: [dot(-25, 0, 9.5), dot(0, 0, 9.5), dot(25, 0, 9.5)],
  warning: [
    { shape: "pi-bang-bar", d: capsulePath(18, 43), box: { x: -9, y: -21.5, w: 18, h: 43 }, x: 0, y: -14, turn: 0, scale: 1, round: true },
    dot(0, 29, 8),
  ],
  error: [{
    shape: "pi-cross", d: "M-17-28Q-23-34-28-28Q-34-23-28-17L-11 0L-28 17Q-34 23-28 28Q-23 34-17 28L0 11L17 28Q23 34 28 28Q34 23 28 17L11 0L28-17Q34-23 28-28Q23-34 17-28L0-11Z",
    box: { x: -34, y: -34, w: 68, h: 68 }, x: 0, y: 0, turn: 0, scale: 1,
  }],
  unknown: [
    { shape: "pi-question", d: "M-20-19C-21-43 23-47 25-22C26-7 8-3 8 8L8 12C8 20-8 20-8 12L-8 7C-8-9 9-13 9-22C9-32-4-32-4-21C-4-12-20-11-20-19Z", box: { x: -22, y: -43, w: 48, h: 64 }, x: 0, y: 0, turn: 0, scale: 1 },
    dot(0, 35, 7),
  ],
};

function plushMark(state: PiMarkedState, color: string, tilt: number) {
  const symbol: AvatarMark = {
    id: `pi-symbol-${state}`,
    parts: ({ time, still }) => symbolParts[state].map((part, index) => {
      let x = part.x, y = part.y, turn = tilt, scale = part.scale;
      // 只变换位置与比例，保留 shape / d，复用毛绒几何缓存。
      if (!still) {
        if (state === "working") {
          const hop = motionPulse(time, 1.65, 0.62, index * 0.2);
          y -= 13 * hop;
          scale += 0.12 * hop;
        } else if (state === "warning") {
          const hop = motionPulse(time, 3.8, 0.9, index * 0.12);
          const settle = motionPulse(time, 3.8, 0.65, 0.8);
          y -= (index === 0 ? 9 : 6) * hop;
          turn += 7 * Math.sin(time * Math.PI * 5) * settle;
          scale += 0.04 * hop;
        } else if (state === "error") {
          const shake = motionPulse(time, 4.6, 1.1);
          turn += 12 * Math.sin(time * Math.PI * 6) * shake;
          x += 2.5 * Math.sin(time * Math.PI * 6) * shake;
          y -= 3 * shake;
          scale += 0.04 * shake;
        } else {
          const peek = motionPulse(time, 4.2, 1.8, index * 0.14);
          turn += 8 * peek;
          y -= (index === 0 ? 5 : 3) * peek;
        }
      }
      const angle = turn * Math.PI / 180;
      return {
        ...part,
        x: x * Math.cos(angle) - y * Math.sin(angle),
        y: x * Math.sin(angle) + y * Math.cos(angle),
        turn: part.turn + angle,
        scale,
      };
    }),
  };
  const pose: AvatarStateDefinition = {
    id: `pi-symbol-pose-${state}`,
    // 只在独立符号实例中隐藏占位身体；π 本身始终使用 PI_STATES。
    pose: ctx => ({ ...ctx.base, marks: [{ mark: symbol, weight: 1 }] }),
  };
  return { color, pose };
}

export const PI_STATE_MARKS = {
  working: plushMark("working", "#23b8ad", -7),
  warning: plushMark("warning", "#ecac32", -10),
  error: plushMark("error", "#e75d69", 5),
  unknown: plushMark("unknown", "#9680d8", 8),
};

export function getPiStateMark(state: PiState) {
  return state === "idle" || state === "success" ? null : PI_STATE_MARKS[state];
}

/** 无 WebGL 或渲染失败时，用相同轮廓提供无底板的透明矢量回退。 */
export function renderPiStateMark(state: PiState): string {
  const mark = getPiStateMark(state);
  return mark ? renderAvatarSvg(PI_DEFINITION, {
    color: mark.color, state: mark.pose, depth: 6, reducedMotion: true,
  }) : "";
}

export function renderPiSvg(state: PiState = "idle", size?: number): string {
  return renderAvatarSvg(PI_DEFINITION, {
    color: PI_COLOR,
    eyeColor: PI_EYE_COLOR,
    state: PI_STATES[state],
    depth: 6,
    reducedMotion: true,
    size,
  });
}

/** 小图标沿用已认可预览的矢量立体渲染，不叠加颗粒纹理。 */
export function renderPiIcon(size = 512): string {
  return renderAvatarSvg({ ...PI_DEFINITION, name: 'Metapi π' }, {
    color: '#148bd2', eyeColor: '#102c42', size, depth: 6, reducedMotion: true,
  });
}
