import { describe, expect, it } from "vitest";
import { computePose, validateAvatar } from "open-bot-avatar";
import { readFileSync, readdirSync } from "node:fs";
import { PI_DEFINITION, PI_STATES, renderPiSvg } from "./pi";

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
});
