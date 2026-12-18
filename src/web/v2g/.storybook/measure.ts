import { MotionGlobalConfig } from 'motion/react';
import { afterEach, vi } from 'vitest';
import { checkLayout } from './invariants';
import { readLayout } from './layout';
import type { Measurement } from './ratchet';
import { evaluateStoryReadiness } from './readiness';
import { viewports } from './viewports';

// 仅作用于测试 iframe。系统减少动态效果不会自动跳过 Motion 的延迟和位移。
MotionGlobalConfig.skipAnimations = true;

async function readyRoot(storyId: string) {
  let fatalError: Error | null = null;
  try {
    return await vi.waitFor(() => {
      const result = evaluateStoryReadiness(storyId, document);
      if (result.status === 'failed') {
        fatalError = new Error(result.reason);
        return result;
      }
      if (result.status === 'pending') throw new Error(result.reason);
      return result;
    }, { timeout: 12000 }).then((result) => {
      if (fatalError) throw fatalError;
      if (result.status !== 'ready') throw new Error(`未就绪 ${storyId}`);
      return result.root;
    });
  } catch (error) {
    if (fatalError) throw fatalError;
    throw error;
  }
}

function nextFrame() {
  return new Promise(resolve => requestAnimationFrame(resolve));
}

// addon-vitest 将 story id 放在测试元数据中，测量必须在下一次挂载清理 DOM 前完成。
afterEach(async ({ task }) => {
  const { storyId } = task.meta as { storyId?: string };
  if (!storyId) throw new Error('缺少 story id');
  const root = await readyRoot(storyId);
  await document.fonts.ready;
  // 给 ResizeObserver 和嵌套帧一次更新机会，结束有限 CSS 动画，保留无限加载指示器。
  for (let i = 0; i < 3; i++) {
    await nextFrame();
    for (const animation of document.getAnimations()) {
      if (Number.isFinite(animation.effect?.getComputedTiming().endTime)) animation.finish();
    }
  }
  const { theme, palette } = document.documentElement.dataset;
  if (!theme || !palette || !root.isConnected) throw new Error('预览未就绪 ' + storyId);

  const mobile = Object.values(viewports).some(v => v.type === 'mobile' && parseFloat(v.styles.width) === innerWidth);
  const layout = readLayout(root, mobile);
  if (!layout.boxes.length && !layout.texts.length) throw new Error('无可测量元素 ' + storyId);
  const measurement: Measurement = {
    storyId, viewport: innerWidth + 'x' + innerHeight, theme, palette,
    checks: mobile ? 3 : 2, textCount: layout.texts.length, boxCount: layout.boxes.length,
    findings: checkLayout(layout),
  };
  Object.assign(task.meta, { measurement });
});
