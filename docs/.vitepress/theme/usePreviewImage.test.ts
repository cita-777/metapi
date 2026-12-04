import { effectScope } from "vue";
import { describe, expect, it, vi } from "vitest";
import { usePreviewImage } from "./usePreviewImage";

const first = { src: "first.png" };
const second = { src: "second.png" };
const third = { src: "third.png" };

describe("官网截图切换", () => {
  it("保留当前截图直到新图解码完成，忽略快速切换后的旧结果", async () => {
    const ready = new Map<string, () => void>();
    const decode = (src: string) => new Promise<void>(resolve => ready.set(src, resolve));
    const scope = effectScope();
    const preview = scope.run(() => usePreviewImage(first, decode))!;
    const loadingSecond = preview.select(second);
    expect(preview.displayed.value).toBe(first);
    const loadingThird = preview.select(third);
    ready.get(third.src)!();
    await loadingThird;
    expect(preview.displayed.value).toBe(third);
    ready.get(second.src)!();
    await loadingSecond;
    expect(preview.displayed.value).toBe(third);
    scope.stop();
  });

  it("解码失败时保留旧图并允许重试，卸载后的结果不再写入", async () => {
    let ready: (() => void) | undefined;
    const decode = vi.fn().mockRejectedValueOnce(new Error("offline"))
      .mockImplementation(() => new Promise<void>(resolve => { ready = resolve; }));
    const scope = effectScope();
    const preview = scope.run(() => usePreviewImage(first, decode))!;
    await preview.select(second);
    expect(preview.displayed.value).toBe(first);
    expect(preview.selected.value).toBe(first);
    expect(preview.error.value).toContain("重试");
    const retry = preview.select(second);
    expect(preview.error.value).toBe("");
    scope.stop();
    ready!();
    await retry;
    expect(preview.displayed.value).toBe(first);
    await preview.select(third);
    expect(decode).toHaveBeenCalledTimes(2);
  });
});
