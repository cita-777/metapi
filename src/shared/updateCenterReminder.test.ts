import { describe, expect, it } from 'vitest';

import { resolveUpdateReminderCandidate } from './updateCenterReminder.js';

describe('updateCenterReminder shared logic', () => {
  it('detects a newer stable release', () => {
    expect(resolveUpdateReminderCandidate({
      currentVersion: '1.2.3',
      latestRelease: { normalizedVersion: '1.3.0', displayVersion: '1.3.0', tagName: 'v1.3.0' },
    })).toEqual(expect.objectContaining({
      source: 'github-release',
      kind: 'new-version',
      candidateKey: 'github-release:v1.3.0',
    }));
  });

  it.each(['1.3.0', '1.2.9', '1.3.0-dev.1', 'invalid'])('不提示相同、较旧或无效的版本 %s', (version) => {
    expect(resolveUpdateReminderCandidate({
      currentVersion: '1.3.0',
      latestRelease: { normalizedVersion: version, displayVersion: version, tagName: `v${version}` },
    })).toBeNull();
  });

  it('开发版升级到同版本正式版时沿用发布标签作为提醒标识', () => {
    expect(resolveUpdateReminderCandidate({
      currentVersion: '2.0.0-dev.10',
      latestRelease: { normalizedVersion: '2.0.0', displayVersion: '2.0.0', tagName: 'v2.0.0' },
    })?.candidateKey).toBe('github-release:v2.0.0');
  });
});
