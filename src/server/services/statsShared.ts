import assert from 'node:assert/strict';
import { roundPercent } from '../shared/numbers.js';
import {
  formatLocalDateTime,
  getLocalHourAnchor,
  parseStoredUtcDateTime,
  type StoredUtcDateTimeInput,
} from "./localTimeService.js";

export function toRoundedMicroNumber(value: number | null | undefined): number {
  return Math.round((value || 0) * 1_000_000) / 1_000_000;
}

const SITE_AVAILABILITY_BUCKET_COUNT = 24;
const SITE_AVAILABILITY_BUCKET_MS = 60 * 60 * 1000;

export type SiteAvailabilitySiteRow = {
  id: number;
  name: string;
  url: string | null;
  platform: string | null;
  sortOrder: number | null;
  isPinned: boolean | null;
};

export type SiteAvailabilityHourAggregateRow = {
  siteId: number | null;
  hourStartUtc: StoredUtcDateTimeInput;
  totalRequests: number | null;
  successCount: number | null;
  failedCount: number | null;
  totalLatencyMs: number | null;
  latencyCount: number | null;
};

type SiteAvailabilityBucketAccumulator = {
  startUtc: string;
  label: string;
  totalRequests: number;
  successCount: number;
  failedCount: number;
  latencyTotalMs: number;
  latencyCount: number;
};

function roundAvailabilityPercent(value: number | null): number | null {
  if (value == null || !Number.isFinite(value)) return null;
  return roundPercent(value, 1);
}

function createSiteAvailabilityBucketTemplate(startMs: number) {
  return Array.from({ length: SITE_AVAILABILITY_BUCKET_COUNT }, (_, index) => {
    const bucketStart = new Date(startMs + index * SITE_AVAILABILITY_BUCKET_MS);
    return {
      startUtc: bucketStart.toISOString(),
      label: formatLocalDateTime(bucketStart),
      totalRequests: 0,
      successCount: 0,
      failedCount: 0,
      latencyTotalMs: 0,
      latencyCount: 0,
    } satisfies SiteAvailabilityBucketAccumulator;
  });
}

function createSiteAvailabilityAccumulatorMap(
  sites: SiteAvailabilitySiteRow[],
  startMs: number,
) {
  const siteMap = new Map<
    number,
    {
      site: SiteAvailabilitySiteRow;
      totalRequests: number;
      successCount: number;
      failedCount: number;
      latencyTotalMs: number;
      latencyCount: number;
      buckets: SiteAvailabilityBucketAccumulator[];
    }
  >();

  for (const site of sites) {
    siteMap.set(site.id, {
      site,
      totalRequests: 0,
      successCount: 0,
      failedCount: 0,
      latencyTotalMs: 0,
      latencyCount: 0,
      buckets: createSiteAvailabilityBucketTemplate(startMs),
    });
  }

  return siteMap;
}

function finalizeSiteAvailabilitySummaries(
  sites: SiteAvailabilitySiteRow[],
  siteMap: ReturnType<typeof createSiteAvailabilityAccumulatorMap>,
) {
  return sites.map((site) => {
    const aggregate = siteMap.get(site.id);
    assert(aggregate);
    return {
      siteId: site.id,
      siteName: site.name,
      siteUrl: site.url,
      platform: site.platform,
      totalRequests: aggregate.totalRequests,
      successCount: aggregate.successCount,
      failedCount: aggregate.failedCount,
      availabilityPercent:
        aggregate.totalRequests > 0
          ? roundAvailabilityPercent((aggregate.successCount / aggregate.totalRequests) * 100)
          : null,
      averageLatencyMs:
        aggregate.latencyCount > 0
          ? Math.round(aggregate.latencyTotalMs / aggregate.latencyCount)
          : null,
      buckets: aggregate.buckets.map((bucket) => ({
        startUtc: bucket.startUtc,
        label: bucket.label,
        totalRequests: bucket.totalRequests,
        successCount: bucket.successCount,
        failedCount: bucket.failedCount,
        availabilityPercent:
          bucket.totalRequests > 0
            ? roundAvailabilityPercent((bucket.successCount / bucket.totalRequests) * 100)
            : null,
        averageLatencyMs:
          bucket.latencyCount > 0
            ? Math.round(bucket.latencyTotalMs / bucket.latencyCount)
            : null,
      })),
    };
  });
}

export function buildSiteAvailabilitySummariesFromHourlyAggregates(
  sites: SiteAvailabilitySiteRow[],
  rows: SiteAvailabilityHourAggregateRow[],
  now = new Date(),
) {
  const endLocal = getLocalHourAnchor(now);
  const startLocal = new Date(
    endLocal.getTime() -
      (SITE_AVAILABILITY_BUCKET_COUNT - 1) * SITE_AVAILABILITY_BUCKET_MS,
  );
  const startMs = startLocal.getTime();
  const rangeMs = SITE_AVAILABILITY_BUCKET_COUNT * SITE_AVAILABILITY_BUCKET_MS;
  const siteMap = createSiteAvailabilityAccumulatorMap(sites, startMs);

  for (const row of rows) {
    if (row.siteId == null) continue;
    const target = siteMap.get(row.siteId);
    if (!target) continue;

    const parsed = parseStoredUtcDateTime(row.hourStartUtc);
    if (!parsed) continue;
    const diffMs = parsed.getTime() - startMs;
    if (diffMs < 0 || diffMs >= rangeMs) continue;

    const bucketIndex = Math.floor(diffMs / SITE_AVAILABILITY_BUCKET_MS);
    const bucket = target.buckets[bucketIndex];
    const totalRequests = Math.max(0, row.totalRequests || 0);
    const successCount = Math.max(0, row.successCount || 0);
    const failedCount = Math.max(0, row.failedCount || 0);
    const totalLatencyMs = Math.max(0, row.totalLatencyMs || 0);
    const latencyCount = Math.max(0, row.latencyCount || 0);

    target.totalRequests += totalRequests;
    target.successCount += successCount;
    target.failedCount += failedCount;
    target.latencyTotalMs += totalLatencyMs;
    target.latencyCount += latencyCount;

    bucket.totalRequests += totalRequests;
    bucket.successCount += successCount;
    bucket.failedCount += failedCount;
    bucket.latencyTotalMs += totalLatencyMs;
    bucket.latencyCount += latencyCount;
  }

  return finalizeSiteAvailabilitySummaries(sites, siteMap);
}
