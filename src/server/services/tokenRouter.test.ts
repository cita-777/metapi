import '../test-fixtures/isolatedDb.js';
import { matchesTokenRouteModelPattern, parseTokenRouteRegexPattern } from '../../shared/tokenRoutePatterns.js';
import { describe, expect, it } from 'vitest';
import { filterRecentlyFailedCandidates, isChannelRecentlyFailed } from './tokenRouter.js';

type Candidate = {
  channel: {
    failCount?: number | null;
    lastFailAt?: string | null;
  };
  id: string;
};

describe('filterRecentlyFailedCandidates', () => {
  it('rejects unsupported lookahead route patterns', () => {
    expect(parseTokenRouteRegexPattern('re:(?=claude)').regex).toBeNull();
    expect(matchesTokenRouteModelPattern('claude-sonnet-4-6', 're:(?=claude)')).toBe(false);
  });

  it('uses a short default recent-failure window', () => {
    const nowMs = Date.now();
    expect(isChannelRecentlyFailed({
      failCount: 1,
      lastFailAt: new Date(nowMs - 20 * 1000).toISOString(),
    }, nowMs)).toBe(false);
  });

  it('expands the avoidance window with fibonacci-style backoff', () => {
    const nowMs = Date.now();
    expect(isChannelRecentlyFailed({
      failCount: 4,
      lastFailAt: new Date(nowMs - 40 * 1000).toISOString(),
    }, nowMs)).toBe(true);
    expect(isChannelRecentlyFailed({
      failCount: 4,
      lastFailAt: new Date(nowMs - 50 * 1000).toISOString(),
    }, nowMs)).toBe(false);
  });

  it('uses the same capped window even for very large historical failure counts', () => {
    const now = Date.now();
    for (const age of [1_000, 31 * 24 * 60 * 60 * 1_000]) {
      const lastFailAt = new Date(now - age).toISOString();
      expect(isChannelRecentlyFailed({ failCount: Number.MAX_SAFE_INTEGER, lastFailAt }, now))
        .toBe(isChannelRecentlyFailed({ failCount: 100, lastFailAt }, now));
    }
  });

  it('prefers healthy channels when at least one healthy channel exists', () => {
    const nowMs = Date.now();
    const candidates: Candidate[] = [
      {
        id: 'failed',
        channel: {
          failCount: 2,
          lastFailAt: new Date(nowMs - 30 * 1000).toISOString(),
        },
      },
      {
        id: 'healthy',
        channel: {
          failCount: 0,
          lastFailAt: null,
        },
      },
    ];

    const result = filterRecentlyFailedCandidates(candidates, nowMs, 600);
    expect(result.map((c) => c.id)).toEqual(['healthy']);
  });

  it('keeps all channels when all channels failed recently', () => {
    const nowMs = Date.now();
    const candidates: Candidate[] = [
      {
        id: 'a',
        channel: {
          failCount: 1,
          lastFailAt: new Date(nowMs - 20 * 1000).toISOString(),
        },
      },
      {
        id: 'b',
        channel: {
          failCount: 3,
          lastFailAt: new Date(nowMs - 40 * 1000).toISOString(),
        },
      },
    ];

    const result = filterRecentlyFailedCandidates(candidates, nowMs, 600);
    expect(result.map((c) => c.id).sort()).toEqual(['a', 'b']);
  });

  it('uses the default recent-failure backoff when avoidSec is omitted', () => {
    const nowMs = Date.now();
    const candidates: Candidate[] = [
      {
        id: 'recent-failure',
        channel: {
          failCount: 3,
          lastFailAt: new Date(nowMs - 5 * 1000).toISOString(),
        },
      },
      {
        id: 'healthy',
        channel: {
          failCount: 0,
          lastFailAt: null,
        },
      },
    ];

    const result = filterRecentlyFailedCandidates(candidates, nowMs);
    expect(result.map((candidate) => candidate.id)).toEqual(['healthy']);
  });

  it('does not penalize stale failures outside the avoidance window', () => {
    const nowMs = Date.now();
    const candidates: Candidate[] = [
      {
        id: 'stale-failure',
        channel: {
          failCount: 5,
          lastFailAt: new Date(nowMs - 20 * 60 * 1000).toISOString(),
        },
      },
      {
        id: 'healthy',
        channel: {
          failCount: 0,
          lastFailAt: null,
        },
      },
    ];

    const result = filterRecentlyFailedCandidates(candidates, nowMs, 600);
    expect(result.map((c) => c.id).sort()).toEqual(['healthy', 'stale-failure']);
  });
});
