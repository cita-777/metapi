import { cleanup } from '@testing-library/react';
import { afterEach, beforeEach, vi } from 'vitest';
import { resetBrowserStorage } from '../../../test-utils/browserStorage';

class Observer {
  observe() {}
  unobserve() {}
  disconnect() {}
  takeRecords() { return []; }
}

// 标签切换会同步检查 playState，结束回调则在调用方绑定后才触发。
function finishedAnimation() {
  const animation = {
    playState: 'finished',
    finished: Promise.resolve(),
    onfinish: null as (() => void) | null,
    cancel() {}, finish() {}, pause() {}, play() {},
    addEventListener() {}, removeEventListener() {},
  };
  queueMicrotask(() => animation.onfinish?.());
  return animation;
}

/** 共享 jsdom 缺少的浏览器接口，页面测试可根据视口提供媒体查询结果。 */
export function setupBrowserTests(matchesMedia: (query: string) => boolean = () => false) {
  beforeEach(() => {
    resetBrowserStorage({ app_language: 'zh' });
    Object.defineProperties(Element.prototype, {
      getAnimations: { configurable: true, value: () => [] },
      scrollIntoView: { configurable: true, value: () => {} },
      animate: { configurable: true, value: finishedAnimation },
    });
    vi.stubGlobal('CSS', { supports: () => false, escape: (value: string) => value });
    vi.stubGlobal('SVGGeometryElement', window.SVGElement);
    vi.stubGlobal('ResizeObserver', Observer);
    vi.stubGlobal('IntersectionObserver', Observer);
    vi.stubGlobal('matchMedia', (query: string) => ({
      media: query,
      get matches() { return matchesMedia(query); },
      addEventListener() {}, removeEventListener() {},
      addListener() {}, removeListener() {},
    }));
    vi.stubGlobal('scrollTo', () => {});
  });

  afterEach(() => {
    cleanup();
    for (const key of ['getAnimations', 'scrollIntoView', 'animate']) Reflect.deleteProperty(Element.prototype, key);
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });
}
