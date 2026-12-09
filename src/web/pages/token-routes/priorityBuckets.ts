import type { RouteChannel } from './types.js';
import { normalizeChannels } from './utils.js';

export type PriorityBucket = {
  priority: number;
  channels: RouteChannel[];
};

export function buildPriorityBuckets(channels: RouteChannel[]): PriorityBucket[] {
  const grouped = new Map<number, RouteChannel[]>();
  for (const channel of normalizeChannels(channels)) {
    const priority = channel.priority ?? 0;
    if (!grouped.has(priority)) grouped.set(priority, []);
    grouped.get(priority)!.push(channel);
  }
  return Array.from(grouped.entries()).map(([priority, bucketChannels]) => ({
    priority,
    channels: bucketChannels,
  }));
}
