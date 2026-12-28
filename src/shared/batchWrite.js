import { z } from 'zod';

export const BATCH_ID_LIMIT = 500;
export const batchIdSchema = z.int().positive();
const distinctIds = z.array(batchIdSchema).min(1).transform((ids) => [...new Set(ids)]);
export const batchIdsSchema = distinctIds.pipe(z.array(batchIdSchema).max(BATCH_ID_LIMIT));
export const batchRequestSchema = z.strictObject({ ids: batchIdsSchema });

// 携带逐项配置的命令与纯 ID 命令使用相同的校验和顺序，重复项保留第一次的配置。
export function distinctBatchItems(items) {
  const ids = batchIdsSchema.parse(items.map((item) => item.id));
  const first = new Map();
  for (const item of items) if (!first.has(item.id)) first.set(item.id, item);
  return { ids, requests: [...first.values()] };
}

const reason = z.string().trim().min(1);
export const batchOutcomeSchema = z.strictObject({
  id: batchIdSchema,
  write: z.enum(['updated', 'unchanged', 'failed']),
  reason: reason.optional(),
  sync: z.enum(['notRequired', 'succeeded', 'failed']),
  syncReason: reason.optional(),
}).refine((item) => (
  (item.write === 'failed') === (item.reason !== undefined)
  && (item.sync === 'failed') === (item.syncReason !== undefined)
  && (item.write !== 'failed' || item.sync === 'notRequired')
), '批量操作的写入、同步状态与原因不一致');

const count = z.int().nonnegative();
const summarySchema = z.strictObject({
  total: count, updated: count, unchanged: count, failed: count,
  syncNotRequired: count, syncSucceeded: count, syncFailed: count,
});

function summarize(items) {
  const summary = {
    total: items.length, updated: 0, unchanged: 0, failed: 0,
    syncNotRequired: 0, syncSucceeded: 0, syncFailed: 0,
  };
  for (const item of items) {
    summary[item.write] += 1;
    if (item.sync === 'failed') summary.syncFailed += 1;
    else if (item.sync === 'succeeded') summary.syncSucceeded += 1;
    else summary.syncNotRequired += 1;
  }
  return summary;
}

export const batchResultSchema = z.strictObject({
  items: z.array(batchOutcomeSchema).min(1).max(BATCH_ID_LIMIT),
  summary: summarySchema,
}).refine(({ items, summary }) => {
  const counts = summarize(items);
  return new Set(items.map((item) => item.id)).size === items.length
    && Object.keys(counts).every((key) => counts[key] === summary[key]);
}, '批量回执含重复 ID 或汇总与明细不符');

// 仅校验响应自身无法发现少回、错回或串批。整批核对通过后才可更新选择。
export function parseBatchResult(requestIds, response) {
  const ids = batchIdsSchema.parse(requestIds);
  const result = batchResultSchema.parse(response);
  if (result.items.length !== ids.length || result.items.some((item, i) => item.id !== ids[i])) {
    throw new Error('批量回执与请求 ID 不一致');
  }
  return result;
}

export function makeBatchResult(requestIds, items) {
  return parseBatchResult(requestIds, { items, summary: summarize(items) });
}

// 取消只阻止尚未发出的写入。已发出的请求仍要核实回执，逐批交给调用方。
export async function* runIdBatches(selection, send, signal) {
  const ids = distinctIds.parse(selection);
  for (let start = 0; start < ids.length; start += BATCH_ID_LIMIT) {
    signal?.throwIfAborted();
    const chunk = ids.slice(start, start + BATCH_ID_LIMIT);
    yield parseBatchResult(chunk, await send([...chunk]));
  }
}
