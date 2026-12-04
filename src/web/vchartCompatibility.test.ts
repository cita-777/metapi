import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const chartFiles = [
  'src/web/components/charts/SiteDistributionChart.tsx',
  'src/web/components/charts/SiteTrendChart.tsx',
  'src/web/components/ModelAnalysisPanel.tsx',
];

describe('VChart compatibility guards', () => {
  it('loads the real VChart package through the test module pipeline', async () => {
    const charts = await import('@visactor/react-vchart');
    expect(charts.VChart).toBeDefined();
  }, 60_000);

  it.each(chartFiles)('%s should not use function formatter syntax', (filePath) => {
    const content = readFileSync(resolve(process.cwd(), filePath), 'utf8');
    expect(content).not.toMatch(/formatter\s*:\s*\(/);
  });
});
