import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';

describe('release workflow', () => {
  it('queues tags and resumes publishing without replacing public assets', () => {
    const workflow = readFileSync('.github/workflows/release.yml', 'utf8');
    expect(workflow).toContain('queue: max');
    expect(workflow).toContain('node scripts/release/verify-public-assets.mjs release-state.json');
  });
});
