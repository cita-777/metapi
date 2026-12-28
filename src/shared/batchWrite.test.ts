import { describe, expect, it, vi } from 'vitest';
import {
  batchRequestSchema, batchResultSchema, makeBatchResult, parseBatchResult, runIdBatches,
  type BatchOutcome,
} from './batchWrite.js';

const ids = Array.from({ length: 500 }, (_, index) => index + 1);
const items: BatchOutcome[] = [
  { id: 9, write: 'updated', sync: 'failed', syncReason: 'syncFailed' },
  { id: 3, write: 'unchanged', sync: 'notRequired' },
  { id: 2, write: 'failed', reason: 'missing', sync: 'notRequired' },
  { id: 7, write: 'updated', sync: 'succeeded' },
];

describe('batch write contract', () => {
  it('accepts 1..500 distinct safe IDs and keeps the first occurrence', () => {
    expect(batchRequestSchema.parse({ ids: [Number.MAX_SAFE_INTEGER] }).ids).toEqual([Number.MAX_SAFE_INTEGER]);
    expect(batchRequestSchema.parse({ ids: [3, ...ids, 3] }).ids).toEqual([3, 1, 2, ...ids.slice(3)]);
    expect(batchRequestSchema.safeParse({ ids: [] }).success).toBe(false);
    expect(batchRequestSchema.safeParse({ ids: [...ids, 1, 501] }).success).toBe(false);
  });

  it.each([0, -1, 1.1, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '2', null])('rejects the entire batch for %s', (id) => {
    expect(batchRequestSchema.safeParse({ ids: [...ids, id] }).success).toBe(false);
  });

  it('checks request order and counts primary and derived results independently', () => {
    const result = makeBatchResult([9, 3, 9, 2, 7], items);
    expect(result.summary).toEqual({
      total: 4, updated: 2, unchanged: 1, failed: 1, syncNotRequired: 2, syncSucceeded: 1, syncFailed: 1,
    });
    expect(parseBatchResult([9, 3, 2, 7], result).items).toEqual(items);
    expect(() => parseBatchResult([9, 3, 2], result)).toThrow();
    expect(() => parseBatchResult([9, 3, 2, 7, 8], result)).toThrow();
    expect(() => parseBatchResult([9, 3, 2, 8], result)).toThrow();
    expect(() => parseBatchResult([3, 9, 2, 7], result)).toThrow();
    expect(() => parseBatchResult([9, 3, 2, 7], { ...result, items: [items[0], { ...items[1], id: 9 }, ...items.slice(2)] })).toThrow();
    expect(batchResultSchema.safeParse({ ...result, summary: { ...result.summary, updated: 3 } }).success).toBe(false);
  });

  it.each([
    { write: 'failed', sync: 'succeeded', reason: 'missing' },
    { write: 'failed', sync: 'failed', reason: 'missing', syncReason: 'syncFailed' },
    { write: 'failed', sync: 'notRequired' },
    { write: 'updated', sync: 'notRequired', reason: 'missing' },
    { write: 'unchanged', sync: 'notRequired', syncReason: 'syncFailed' },
    { write: 'updated', sync: 'failed' },
    { write: 'updated', sync: 'failed', syncReason: ' ' },
    { write: 'updated', sync: 'succeeded', syncReason: 'syncFailed' },
  ])('rejects contradictory or incomplete results %j', (outcome) => {
    expect(() => makeBatchResult([1], [{ id: 1, ...outcome } as BatchOutcome])).toThrow();
  });

  it('finishes the dispatched chunk, then stops before sending the next chunk on cancellation', async () => {
    const controller = new AbortController();
    const send = vi.fn(async (chunk: number[]) => {
      controller.abort();
      return makeBatchResult(chunk, chunk.map((id) => ({ id, write: 'updated', sync: 'notRequired' })));
    });
    const batches = runIdBatches([1, ...ids, 501], send, controller.signal);
    expect((await batches.next()).value?.summary.updated).toBe(500);
    await expect(batches.next()).rejects.toMatchObject({ name: 'AbortError' });
    expect(send).toHaveBeenCalledExactlyOnceWith(ids);
  });

  it('never dispatches an invalid selection or continues after an unconfirmed response', async () => {
    const send = vi.fn(async () => makeBatchResult([9, 3, 2, 7], items));
    await expect(runIdBatches([...ids, 0], send).next()).rejects.toThrow();
    expect(send).not.toHaveBeenCalled();
    const batches = runIdBatches([...ids, 501], send);
    await expect(batches.next()).rejects.toThrow();
    expect((await batches.next()).done).toBe(true);
    expect(send).toHaveBeenCalledOnce();
  });
});
