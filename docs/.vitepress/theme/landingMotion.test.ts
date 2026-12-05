// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mountLandingMotion } from "./landingMotion";

describe("官网动效生命周期", () => {
  let root: HTMLElement;
  let target: HTMLElement;
  let media: MediaQueryList;
  let intersect: IntersectionObserverCallback;
  let disconnect: ReturnType<typeof vi.fn>;
  let animate: ReturnType<typeof vi.fn>;
  let animation: { pause: ReturnType<typeof vi.fn>; play: ReturnType<typeof vi.fn>; finish: ReturnType<typeof vi.fn>; cancel: ReturnType<typeof vi.fn>; finished: Promise<void> };
  let stop: (() => void) | undefined;

  beforeEach(() => {
    root = document.createElement("div");
    root.innerHTML = '<section data-reveal><a href="#target">链接</a></section>';
    document.body.append(root);
    target = root.firstElementChild as HTMLElement;
    vi.spyOn(target, "getBoundingClientRect").mockReturnValue({ top: 1100, bottom: 1200 } as DOMRect);
    media = Object.assign(new EventTarget(), { matches: false }) as MediaQueryList;
    vi.stubGlobal("matchMedia", vi.fn(() => media));
    disconnect = vi.fn();
    vi.stubGlobal("IntersectionObserver", class {
      constructor(callback: IntersectionObserverCallback) { intersect = callback; }
      observe = vi.fn();
      unobserve = vi.fn();
      disconnect = disconnect;
    });
    animation = { pause: vi.fn(), play: vi.fn(), finish: vi.fn(), cancel: vi.fn(), finished: new Promise(() => {}) };
    animate = vi.fn(() => animation);
    Object.defineProperty(Element.prototype, "animate", { configurable: true, value: animate });
  });
  afterEach(() => {
    stop?.();
    stop = undefined;
    root.remove();
    delete (Element.prototype as unknown as Record<string, unknown>).animate;
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });
  const enter = () => intersect([{
    target, isIntersecting: true, intersectionRatio: 1, time: 0, rootBounds: null,
    boundingClientRect: target.getBoundingClientRect(), intersectionRect: target.getBoundingClientRect(),
  }], {} as IntersectionObserver);

  it("只在进入视口时播放一次，后台暂停，并在卸载后取消和移除监听", () => {
    stop = mountLandingMotion(root);
    expect(target.dataset.revealState).toBe("pending");
    expect(animate).not.toHaveBeenCalled();
    enter();
    enter();
    expect(animate).toHaveBeenCalledTimes(1);
    const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
    document.dispatchEvent(new Event("visibilitychange"));
    expect(animation.pause).toHaveBeenCalledTimes(1);
    hidden.mockReturnValue(false);
    document.dispatchEvent(new Event("visibilitychange"));
    expect(animation.play).toHaveBeenCalledTimes(1);
    stop();
    stop();
    expect(animation.cancel).toHaveBeenCalledTimes(1);
    expect(disconnect).toHaveBeenCalledTimes(1);
    document.dispatchEvent(new Event("visibilitychange"));
    enter();
    expect(animation.play).toHaveBeenCalledTimes(1);
    expect(animate).toHaveBeenCalledTimes(1);
    expect(target.dataset.revealState).toBeUndefined();
  });

  it("运行时改为减少动态效果会显示全部内容并停止正在播放的动画", () => {
    const other = target.cloneNode(true) as HTMLElement;
    root.append(other);
    vi.spyOn(other, "getBoundingClientRect").mockReturnValue({ top: 1300, bottom: 1400 } as DOMRect);
    stop = mountLandingMotion(root);
    enter();
    Object.defineProperty(media, "matches", { value: true });
    media.dispatchEvent(new Event("change"));
    expect(animation.cancel).toHaveBeenCalledTimes(1);
    expect(other.dataset.revealState).toBe("shown");
    expect(root.querySelector('[data-reveal-state="pending"]')).toBeNull();
  });

  it("键盘直接到达尚未显现的链接时立即显示内容", () => {
    stop = mountLandingMotion(root);
    target.querySelector("a")!.focus();
    expect(target.dataset.revealState).toBe("shown");
    expect(animate).not.toHaveBeenCalled();
  });

  it("鼠标聚焦不突然结束节点位移，移出视口后停止装饰动画", () => {
    stop = mountLandingMotion(root);
    enter();
    const link = target.querySelector("a")!;
    vi.spyOn(link, "matches").mockReturnValue(false);
    link.focus();
    expect(animation.finish).not.toHaveBeenCalled();
    intersect([{
      target, isIntersecting: false, intersectionRatio: 0, time: 0, rootBounds: null,
      boundingClientRect: target.getBoundingClientRect(), intersectionRect: target.getBoundingClientRect(),
    }], {} as IntersectionObserver);
    expect(animation.cancel).toHaveBeenCalledTimes(1);
    expect(target.dataset.revealState).toBe("shown");
  });

  it("减少动态效果和缺少动画 API 的浏览器都保留可见的静态页面", () => {
    Object.defineProperty(media, "matches", { value: true, configurable: true });
    stop = mountLandingMotion(root);
    expect(target.dataset.revealState).toBe("shown");
    expect(animate).not.toHaveBeenCalled();
    stop();
    Object.defineProperty(media, "matches", { value: false });
    vi.stubGlobal("IntersectionObserver", undefined);
    stop = mountLandingMotion(root);
    expect(target.dataset.revealState).toBe("shown");
  });
});
