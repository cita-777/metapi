import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create } from 'react-test-renderer';
import SiteDistributionChart from './SiteDistributionChart.js';
import { VChart } from '@visactor/react-vchart';

vi.mock('@visactor/react-vchart', () => ({
  VChart: () => null,
}));

describe('SiteDistributionChart', () => {
  const originalDocument = globalThis.document;
  const originalGetComputedStyle = globalThis.getComputedStyle;
  const originalMutationObserver = globalThis.MutationObserver;

  beforeEach(() => {
    globalThis.document = {
      documentElement: {
        getAttribute: vi.fn(),
      },
    } as unknown as Document;
    Reflect.deleteProperty(globalThis as typeof globalThis & Record<string, unknown>, 'getComputedStyle');
    Reflect.deleteProperty(globalThis as typeof globalThis & Record<string, unknown>, 'MutationObserver');
  });

  afterEach(() => {
    globalThis.document = originalDocument;
    globalThis.getComputedStyle = originalGetComputedStyle;
    globalThis.MutationObserver = originalMutationObserver;
  });

  it('renders with fallback label color when browser theme APIs are unavailable', async () => {
    let renderer!: WebTestRenderer;

    await expect(act(async () => {
      renderer = create(
        <SiteDistributionChart
          data={[
            {
              siteName: 'Demo Site',
              platform: 'demo',
              totalBalance: 12.34,
              totalSpend: 1.23,
              accountCount: 2,
            },
          ]}
        />,
      );
    })).resolves.toBeUndefined();

    renderer.unmount();
  });

  it('avoids overcrowding a many-site pie while retaining every site in the legend', () => {
    const data = Array.from({ length: 12 }, (_, index) => ({
      siteName: `长站点名称-${index}`, platform: 'demo', totalBalance: index, totalSpend: 1, accountCount: 1,
    }));
    let renderer!: WebTestRenderer;
    try {
      act(() => { renderer = create(<SiteDistributionChart data={data} />); });
      const spec = renderer.root.findByType(VChart).props.spec;
      expect(spec.label.visible).toBe(false);
      expect(spec.data[0].values).toHaveLength(11);
      expect(renderer.root.findAll((node) => typeof node.props.title === 'string' && node.props.title.startsWith('长站点名称-'))).toHaveLength(12);
      act(() => { renderer.update(<SiteDistributionChart data={data.slice(0, 4)} />); });
      expect(renderer.root.findByType(VChart).props.spec.label.visible).toBe(true);
    } finally { renderer?.unmount(); }
  });
});
