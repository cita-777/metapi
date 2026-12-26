export type StoryReadinessResult =
  | { status: 'ready'; root: Element }
  | { status: 'pending'; reason: string }
  | { status: 'failed'; reason: string };

export function evaluateStoryReadiness(storyId: string, doc: Document): StoryReadinessResult {
  const main = doc.querySelector('main');
  if (!main?.firstElementChild) {
    return { status: 'pending', reason: `未挂载 story ${storyId}` };
  }

  const isLoadingStory = storyId.endsWith('--loading');
  const isErrorStory = storyId.endsWith('--error');
  const isEmptyStory = storyId.endsWith('--empty');

  const root = storyId.startsWith('v2g-路由详情--') && !isErrorStory && !isLoadingStory
    ? doc.querySelector('[data-workbench-modal]')
    : main;
  if (!root) {
    return { status: 'pending', reason: '路由详情未打开' };
  }
  // 弹窗挂载时是透明的，入场动画开始后才显示；此时测量会跳过整个弹窗。
  if (doc.defaultView?.getComputedStyle(root).opacity === '0') {
    return { status: 'pending', reason: '弹窗尚未显示' };
  }

  const alertEl = root.querySelector('[role="alert"]');
  if (isLoadingStory) {
    if (alertEl) {
      return { status: 'failed', reason: `加载场景出现错误提示: ${alertEl.textContent?.trim() || 'unknown'}` };
    }
    return { status: 'ready', root };
  }

  const statusText = root.querySelector('[role="status"]')?.textContent?.trim() ?? '';
  if (statusText.startsWith('正在读取') || statusText.startsWith('正在加载')) {
    return { status: 'pending', reason: '仍在加载' };
  }

  if (isErrorStory) {
    if (!alertEl) {
      return { status: 'pending', reason: '错误场景尚未渲染 [role="alert"]' };
    }
    return { status: 'ready', root };
  }

  if (alertEl) {
    return { status: 'failed', reason: `场景 ${storyId} 意外出现错误提示: ${alertEl.textContent?.trim() || 'unknown'}` };
  }

  if (isEmptyStory) {
    return { status: 'ready', root };
  }

  const hasContent = Boolean(
    root.querySelector('tbody tr, li, svg, canvas, [data-chart], .lc-core-frame, table, p, h1, h2, h3, button'),
  );
  if (!hasContent) {
    return { status: 'pending', reason: `场景 ${storyId} 尚未渲染数据内容` };
  }

  return { status: 'ready', root };
}
