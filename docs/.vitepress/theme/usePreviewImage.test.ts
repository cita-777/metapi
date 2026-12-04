import { effectScope } from "vue";
import { describe, expect, it, vi } from "vitest";
import { usePreviewImage } from "./usePreviewImage";

const first = { src: "first.png" };
const second = { src: "second.png" };
const third = { src: "third.png" };

describe("官网截图切换", () => {
  it("首次截图失败后可重新选择同一项并重建图像，旧截图错误不污染新图", async () => {
    const decode = vi.fn().mockResolvedValue(undefined);
    const scope = effectScope();
    const preview = scope.run(() => usePreviewImage(first, decode))!;
    preview.failed(first.src);
    expect(preview.error.value).toBe(true);
    await preview.select(first);
    expect(decode).toHaveBeenCalledWith(first.src);
    expect(preview.revision.value).toBe(1);
    expect(preview.error.value).toBe(false);
    await preview.select(second);
    preview.failed(first.src);
    expect(preview.error.value).toBe(false);
    scope.stop();
  });
  it("新截图解码完成时清除旧截图在等待期间产生的错误", async () => {
    let ready!: () => void;
    const scope = effectScope();
    const preview = scope.run(() => usePreviewImage(first, () => new Promise<void>(resolve => { ready = resolve; })))!;
    const pending = preview.select(second);
    preview.failed(first.src);
    expect(preview.error.value).toBe(true);
    ready();
    await pending;
    expect(preview.displayed.value).toBe(second);
    expect(preview.error.value).toBe(false);
    scope.stop();
  });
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
    expect(preview.error.value).toBe(true);
    const retry = preview.select(second);
    expect(preview.error.value).toBe(false);
    scope.stop();
    ready!();
    await retry;
    expect(preview.displayed.value).toBe(first);
    await preview.select(third);
    expect(decode).toHaveBeenCalledTimes(2);
  });
});
