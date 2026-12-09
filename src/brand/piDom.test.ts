// @vitest-environment jsdom
import { describe, expect, it, vi } from "vitest";
import { mountPi } from "./piDom";
import { PI_STATES, getPiStateMark } from "./pi";

const { mount, update, destroy } = vi.hoisted(() => ({
  mount: vi.fn(),
  update: vi.fn(),
  destroy: vi.fn(),
}));
vi.mock("open-bot-avatar/dom", () => ({ mountAvatar: mount }));
vi.mock("open-bot-avatar/materials/fluffy", () => ({ fluffy: {} }));

describe("π DOM 生命周期", () => {
  it("preserves the material while switching between a still frame and interaction", () => {
    vi.resetAllMocks();
    mount.mockReturnValue({ update, destroy });
    const avatar = mountPi(document.createElement("div"), { still: true });
    expect(mount).toHaveBeenCalledWith(
      expect.any(HTMLElement),
      expect.objectContaining({ still: true, depth: 6 }),
    );
    avatar.update({ still: false, followPointer: true });
    expect(update).toHaveBeenLastCalledWith(
      expect.objectContaining({ still: false, followPointer: true }),
    );
    avatar.update({ still: true, followPointer: false });
    expect(update).toHaveBeenLastCalledWith(
      expect.objectContaining({ still: true, followPointer: false }),
    );
    avatar.destroy();
  });

  it("releases the body and symbol renderers exactly once and ignores late updates", () => {
    vi.resetAllMocks();
    const destroySymbol = vi.fn();
    mount.mockReturnValueOnce({ update, destroy });
    mount.mockReturnValueOnce({ update: vi.fn(), destroy: destroySymbol });
    const host = document.createElement("div");
    const avatar = mountPi(host);
    avatar.update({ state: "error" });
    expect(update).toHaveBeenCalledWith(
      expect.objectContaining({ state: PI_STATES.error }),
    );
    avatar.destroy();
    avatar.destroy();
    avatar.update({ state: "success" });
    expect(destroy).toHaveBeenCalledTimes(1);
    expect(destroySymbol).toHaveBeenCalledTimes(1);
    expect(update).toHaveBeenCalledTimes(1);
    expect(host.childNodes.length).toBe(0);
  });

  it("reuses unchanged symbols and releases them when changing or clearing the state", () => {
    vi.resetAllMocks();
    const destroyWorking = vi.fn();
    const updateWorking = vi.fn();
    const destroyError = vi.fn();
    mount.mockReturnValueOnce({ update, destroy });
    mount.mockReturnValueOnce({ update: updateWorking, destroy: destroyWorking });
    mount.mockReturnValueOnce({ update: vi.fn(), destroy: destroyError });
    const avatar = mountPi(document.createElement("div"));
    avatar.update({ state: "working" });
    expect(mount).toHaveBeenLastCalledWith(expect.any(HTMLElement), expect.objectContaining({
      state: getPiStateMark("working")?.pose,
      reducedMotion: "system",
      followPointer: false,
      still: false,
    }));
    expect(mount.mock.calls.at(-1)?.[1].still).not.toBe(true);
    avatar.update({ state: "working", followPointer: true });
    expect(mount).toHaveBeenCalledTimes(2);
    expect(destroyWorking).not.toHaveBeenCalled();
    avatar.update({ state: "working", still: true });
    expect(updateWorking).toHaveBeenLastCalledWith({ still: true });
    avatar.update({ state: "error" });
    expect(destroyWorking).toHaveBeenCalledTimes(1);
    avatar.update({ state: "success" });
    expect(destroyError).toHaveBeenCalledTimes(1);
    avatar.update({ state: "idle" });
    avatar.destroy();
    expect(destroyWorking).toHaveBeenCalledTimes(1);
    expect(destroyError).toHaveBeenCalledTimes(1);
    expect(destroy).toHaveBeenCalledTimes(1);
  });

  it("keeps a stateful static image when dynamic rendering is unavailable", () => {
    vi.resetAllMocks();
    mount.mockImplementation(() => {
      throw new Error("No canvas");
    });
    const host = document.createElement("div");
    const avatar = mountPi(host);
    const initial = host.innerHTML;
    expect(host.querySelectorAll("svg")).toHaveLength(1);
    avatar.update({ state: "error" });
    expect(host.innerHTML).not.toEqual(initial);
    expect(host.querySelectorAll("svg")).toHaveLength(2);
    avatar.update({ state: "unknown" });
    expect(host.querySelectorAll("svg")).toHaveLength(2);
    avatar.update({ state: "idle" });
    expect(host.querySelectorAll("svg")).toHaveLength(1);
    avatar.destroy();
    expect(host.childNodes.length).toBe(0);
  });
});
