import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create, type ReactTestInstance } from 'react-test-renderer';
import ModelAnalysisPanel from './ModelAnalysisPanel.js';

vi.mock('@visactor/react-vchart', () => ({
  VChart: () => <div>mock-chart</div>,
}));

vi.mock('./BrandIcon.js', () => ({
  InlineBrandIcon: () => <span>brand-icon</span>,
}));

function collectText(node: ReactTestInstance): string {
  return (node.children || []).map((child) => {
    if (typeof child === 'string') return child;
    return collectText(child);
  }).join('');
}

describe('ModelAnalysisPanel token summaries', () => {
  const originalDocument = globalThis.document;
  const originalGetComputedStyle = globalThis.getComputedStyle;
  const originalMutationObserver = globalThis.MutationObserver;

  beforeEach(() => {
    globalThis.document = {
      documentElement: {},
    } as unknown as Document;
    globalThis.getComputedStyle = vi.fn(() => ({
      getPropertyValue: () => '#9ca3af',
    })) as unknown as typeof getComputedStyle;
    globalThis.MutationObserver = class {
      observe() {}
      disconnect() {}
    } as unknown as typeof MutationObserver;
  });

  afterEach(() => {
    globalThis.document = originalDocument;
    globalThis.getComputedStyle = originalGetComputedStyle;
    globalThis.MutationObserver = originalMutationObserver;
  });

  it('keeps long model names available in the scrollable ranking', () => {
    const model = 'model-with-a-very-long-deployment-and-version-name-2026-12-03';
    let root!: WebTestRenderer;
    try {
      act(() => {
        root = create(<ModelAnalysisPanel data={{
          totals: { calls: 12 },
          window: { start: '2026-11-28', end: '2026-12-04', days: 7 },
          callRanking: [{ model, calls: 12, successRate: 75, avgLatencyMs: 500, spend: 0.012, tokens: 1200 }],
        }} />);
      });
      act(() => { root.root.findAllByType('button').find((button) => collectText(button).includes('排行榜'))!.props.onClick(); });
      const ranking = root.root.findByProps({ className: 'model-analysis-ranking' });
      expect(collectText(ranking)).toContain(model);
      expect(collectText(ranking)).toContain('75.0%');
      expect(collectText(ranking)).toContain('Tokens');
      expect(collectText(ranking)).toContain('1.2K');
      expect(collectText(ranking)).toContain('全部模型按调用次数排序，每页 10 项');
      expect(collectText(root.root)).toContain('2026-11-28 — 2026-12-04');
      expect(ranking.props.style.overflowX).toBe('auto');
    } finally { root?.unmount(); }
  });

  it('renders total token summaries with compact units', () => {
    let root!: WebTestRenderer;

    act(() => {
      root = create(
        <ModelAnalysisPanel
          data={{
            totals: {
              spend: 0.123456,
              calls: 10,
              tokens: 611_540_335,
            },
          }}
        />,
      );
    });

    const rendered = collectText(root!.root);

    expect(rendered).toContain('总 Tokens');
    expect(rendered).toContain('611.5M');

    root?.unmount();
  });

  it('makes models beyond the top ten reachable and clamps the page after data shrinks', () => {
    const callRanking = Array.from({ length: 12 }, (_, index) => ({
      model: `model-${index + 1}`, calls: 12 - index, tokens: (index + 1) * 1000,
      successRate: 100, avgLatencyMs: 100, spend: 0.1,
    }));
    let root!: WebTestRenderer;
    try {
      act(() => { root = create(<ModelAnalysisPanel data={{ totals: { calls: 78 }, callRanking }} />); });
      act(() => root.root.findAllByType('button').find((node) => collectText(node).includes('排行榜'))!.props.onClick());
      expect(root.root.findAllByType('code').map(collectText)).not.toContain('model-11');
      act(() => root.root.findByProps({ 'aria-label': '下一页' }).props.onClick());
      const ranking = root.root.findByProps({ className: 'model-analysis-ranking' });
      expect(collectText(ranking)).toContain('model-11');
      expect(collectText(ranking)).toContain('11K');
      expect(collectText(ranking)).toContain('12K');
      expect(root.root.findByProps({ 'aria-label': '下一页' }).props.disabled).toBe(true);
      act(() => root.update(<ModelAnalysisPanel data={{ totals: { calls: 12 }, callRanking: callRanking.slice(0, 1) }} />));
      expect(collectText(root.root)).toContain('model-1');
      expect(root.root.findAllByProps({ 'aria-label': '模型用量分页' })).toHaveLength(0);
    } finally { act(() => root?.unmount()); }
  });

  it('renders with fallback label color when browser theme APIs are unavailable', async () => {
    globalThis.document = {
      documentElement: {},
    } as unknown as Document;
    Reflect.deleteProperty(globalThis as typeof globalThis & Record<string, unknown>, 'getComputedStyle');
    Reflect.deleteProperty(globalThis as typeof globalThis & Record<string, unknown>, 'MutationObserver');

    let root!: WebTestRenderer;

    await expect(act(async () => {
      root = create(
        <ModelAnalysisPanel
          data={{
            totals: {
              spend: 0.123456,
              calls: 10,
              tokens: 611_540_335,
            },
          }}
        />,
      );
    })).resolves.toBeUndefined();

    root?.unmount();
  });
});
