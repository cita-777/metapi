import { create } from 'react-test-renderer';
import { expect, it, vi } from 'vitest';
import { collectText } from '../test-utils/renderer.js';
import { DEBUG_TABS } from './helpers/modelTesterSession.js';
import DebugPanel from './model-tester/DebugPanel.js';

it.each([null, '2026-03-19T13:42:00.000Z'])('调试面板显示请求时间 %s', (timestamp) => {
  const root = create(<DebugPanel
    presence={{ shouldRender: true, isVisible: true }} isMobile={false}
    debugTimestamp={timestamp} activeDebugTab={DEBUG_TABS.RESPONSE} onTabChange={vi.fn()}
    debugTabContent="响应正文" debugTimeline={[]}
  />);
  try {
    expect(collectText(root.root)).toContain(timestamp ? new Date(timestamp).toLocaleString() : '--');
  } finally {
    root.unmount();
  }
});
