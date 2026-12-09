import { describe, expect, it } from 'vitest';
import type { RouteChannel } from './types.js';
import { buildPriorityBuckets } from './priorityBuckets.js';

function buildChannel(id: number, priority: number): RouteChannel {
  return {
    id,
    routeId: 1,
    accountId: 100 + id,
    tokenId: 200 + id,
    sourceModel: id % 2 === 0 ? 'model-b' : 'model-a',
    priority,
    weight: 10,
    enabled: true,
    manualOverride: false,
    successCount: 0,
    failCount: 0,
    cooldownUntil: null,
    account: { username: `user-${id}` },
    site: { id: 300 + id, name: `site-${id}`, platform: 'new-api' },
    token: { id: 200 + id, name: `token-${id}`, accountId: 100 + id, enabled: true, isDefault: true },
  };
}

describe('priority bucket helpers', () => {
  it('groups duplicate priorities into the same bucket', () => {
    const buckets = buildPriorityBuckets([
      buildChannel(1, 0),
      buildChannel(2, 0),
      buildChannel(3, 2),
      buildChannel(4, 2),
    ]);

    expect(buckets).toHaveLength(2);
    expect(buckets[0]).toMatchObject({ priority: 0 });
    expect(buckets[0].channels.map((channel) => channel.id)).toEqual([1, 2]);
    expect(buckets[1]).toMatchObject({ priority: 2 });
    expect(buckets[1].channels.map((channel) => channel.id)).toEqual([3, 4]);
  });
});
