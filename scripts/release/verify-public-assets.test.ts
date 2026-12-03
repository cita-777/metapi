import { describe, expect, it } from 'vitest';
import { verifyPublicAssets } from './verify-public-assets.mjs';

describe('published release promotion recovery', () => {
  it('accepts complete existing assets without requiring reupload', () => {
    expect(() => verifyPublicAssets({ isDraft: false, assets: [{ name: 'app.zip', size: 50 }, { name: 'checksums.txt', size: 64 }] }, ['app.zip', 'checksums.txt'])).not.toThrow();
  });
  it.each([
    { isDraft: true, assets: [{ name: 'app.zip', size: 50 }] },
    { isDraft: false, assets: [] },
    { isDraft: false, assets: [{ name: 'app.zip', size: 0 }] },
    { isDraft: false, assets: [{ name: 'app.zip', size: 50 }, { name: 'app.zip', size: 50 }] },
  ])('rejects incomplete publication before promotion', (release) => {
    expect(() => verifyPublicAssets(release, ['app.zip'])).toThrow();
  });
});
