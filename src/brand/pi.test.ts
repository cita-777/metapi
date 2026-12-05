import { describe, expect, it } from "vitest";
import { computePose, validateAvatar } from "open-bot-avatar";
import { readFileSync, readdirSync } from "node:fs";
import { PI_DEFINITION, PI_STATES, PI_STATE_MARKS, renderPiSvg } from "./pi";

describe("π 品牌契约", () => {
  it("has a valid silhouette and keeps it visible in every state, including reduced motion", () => {
    expect(validateAvatar(PI_DEFINITION).ok).toBe(true);
    for (const state of Object.values(PI_STATES)) {
      for (const reducedMotion of [false, true]) {
        const pose = computePose({ seed: 7, time: 3, state, reducedMotion });
        expect(pose.marks).toEqual([]);
        expect(pose.ribbons).toBe(0);
        expect(pose.sx).toBeGreaterThan(0.9);
        expect(pose.sy).toBeGreaterThan(0.9);
      }
    }
    expect(renderPiSvg("success")).not.toEqual(renderPiSvg("error"));
  });

  it("keeps the shared presentation boundary free of application and server data imports", () => {
    for (const name of readdirSync(import.meta.dirname).filter(
      (name) => !name.includes(".test.") && name.endsWith(".ts"),
    )) {
      const source = readFileSync(new URL(name, import.meta.url), "utf8");
      const imports = [...source.matchAll(/from\s+['"]([^'"]+)['"]/g)].map(
        (match) => match[1],
      );
      expect(
        imports.filter((path) => /server|web\/api|fastify|database/.test(path)),
      ).toEqual([]);
      expect(source).not.toMatch(/\bfetch\s*\(/);
    }
  });

  it("animates every body state while holding its reduced-motion pose across time", () => {
    for (const state of Object.values(PI_STATES)) {
      const frozen = computePose({ seed: 7, time: 0, stateAge: 0, state, reducedMotion: true });
      const motion = new Set<string>();
      for (let frame = 0; frame <= 120; frame += 1) {
        const time = frame / 10;
        expect(computePose({ seed: 7, time, stateAge: time, state, reducedMotion: true })).toEqual(frozen);
        const pose = computePose({ seed: 7, time, stateAge: time, state, reducedMotion: false });
        expect(pose.marks).toEqual([]);
        expect(pose.sx).toBeGreaterThan(0.9);
        expect(pose.sy).toBeGreaterThan(0.9);
        expect(pose.sx).toBeLessThan(1.1);
        expect(pose.sy).toBeLessThan(1.1);
        motion.add(JSON.stringify([pose.roll, pose.lift, pose.sx, pose.sy]));
      }
      expect(motion.size).toBeGreaterThan(30);
    }
  });

  it("moves the plush symbols without rebuilding their outlines and freezes them under reduced motion", () => {
    for (const { pose: state } of Object.values(PI_STATE_MARKS)) {
      const mark = computePose({ seed: 7, time: 0, state, reducedMotion: false }).marks[0].mark;
      const frozen = mark.parts({ unit: 80, time: 0, still: true });
      const geometry = frozen.map(({ shape, d, box }) => ({ shape, d, box }));
      const frames = new Set<string>();
      for (let frame = 0; frame <= 60; frame += 1) {
        const time = frame / 10;
        expect(mark.parts({ unit: 80, time, still: true })).toEqual(frozen);
        const parts = mark.parts({ unit: 80, time, still: false });
        expect(parts.map(({ shape, d, box }) => ({ shape, d, box }))).toEqual(geometry);
        frames.add(JSON.stringify(parts));
      }
      expect(frames.size).toBeGreaterThan(10);
    }
  });
});
