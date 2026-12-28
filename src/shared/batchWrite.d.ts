import type { z } from 'zod';

export declare const BATCH_ID_LIMIT = 500;
export declare const batchIdSchema: z.ZodType<number, number>;
export declare const batchIdsSchema: z.ZodType<number[], number[]>;
export declare const batchRequestSchema: z.ZodObject<{ ids: typeof batchIdsSchema }, z.core.$strict>;
export declare function distinctBatchItems<T extends { id: number }>(items: readonly T[]): { ids: number[]; requests: T[] };

export type BatchOutcome = { id: number } & (
  | { write: 'failed'; reason: string; sync: 'notRequired'; syncReason?: never }
  | ({ write: 'updated' | 'unchanged'; reason?: never } & (
    | { sync: 'notRequired' | 'succeeded'; syncReason?: never }
    | { sync: 'failed'; syncReason: string }
  ))
);

export type BatchResult = {
  items: BatchOutcome[];
  summary: {
    total: number;
    updated: number;
    unchanged: number;
    failed: number;
    syncNotRequired: number;
    syncSucceeded: number;
    syncFailed: number;
  };
};
export declare const batchOutcomeSchema: z.ZodType<BatchOutcome, BatchOutcome>;
export declare const batchResultSchema: z.ZodType<BatchResult, BatchResult>;
export declare function parseBatchResult(requestIds: readonly number[], response: unknown): BatchResult;
export declare function makeBatchResult(requestIds: readonly number[], items: readonly BatchOutcome[]): BatchResult;
export declare function runIdBatches(
  selection: readonly number[], send: (ids: number[]) => Promise<unknown>, signal?: AbortSignal,
): AsyncGenerator<BatchResult, void>;
