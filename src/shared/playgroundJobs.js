import { z } from 'zod';

const id = z.uuid();
const text = z.string().trim().min(1);
const file = z.strictObject({ field: text, name: text, mimeType: text, dataUrl: text });
export const playgroundRequestSchema = z.strictObject({
  path: text, method: z.enum(['POST', 'GET', 'DELETE']).optional(),
  requestKind: z.enum(['json', 'multipart', 'empty']).optional(),
  stream: z.boolean().optional(), jobMode: z.boolean().optional(), rawMode: z.boolean().optional(),
  downstreamKeyId: z.int().positive().optional(), forcedChannelId: z.int().positive().nullable().optional(),
  jsonBody: z.unknown().optional(), rawJsonText: z.string().optional(),
  multipartFields: z.record(z.string(), z.string()).optional(), multipartFiles: z.array(file).optional(),
}).refine((body) => body.downstreamKeyId === undefined || body.forcedChannelId == null);

export const playgroundLookupSchema = z.strictObject({ jobId: id });
export const playgroundSubscriptionSchema = playgroundLookupSchema.extend({ afterRevision: z.int().nonnegative().optional() });
export const playgroundCancellationSchema = playgroundLookupSchema.extend({ ownerToken: id });
export const playgroundSnapshotSchema = playgroundLookupSchema.extend({
  revision: z.int().positive(), createdAt: z.iso.datetime(), updatedAt: z.iso.datetime(), expiresAt: z.iso.datetime(),
  status: z.enum(['pending', 'succeeded', 'incomplete', 'failed', 'cancelled', 'expired']),
  message: text.optional(),
});

// 取消记录随本次读流释放。停读可以先于远端取消，只有取消被拒后才允许下次手动重试。
/** @type {WeakMap<AbortController, Set<{ jobId: string, ownerToken: string, promise: Promise<void> }>>} */
const cancellations = new WeakMap();

/**
 * 页面离开或主动停止时，先停读。网络断线只退订，不调用本函数。
 * @typedef {{kind: 'foreground'} | {kind: 'page-owned', jobId: string, ownerToken: string} |
 *   {kind: 'recovered', jobId: string} | {kind: 'background', taskId: string}} PlaygroundOwnership
 * @param {PlaygroundOwnership} execution
 * @param {AbortController} reader
 * @param {(input: {jobId: string, ownerToken: string}) => Promise<unknown>} cancel
 */
export async function stopPlaygroundExecution(execution, reader, cancel) {
  if (!reader.signal.aborted) reader.abort();
  if (execution.kind !== 'page-owned') return;

  const { jobId, ownerToken } = execution;
  let attempts = cancellations.get(reader);
  if (!attempts) {
    attempts = new Set();
    cancellations.set(reader, attempts);
  }
  for (const current of attempts) {
    if (current.jobId === jobId && current.ownerToken === ownerToken) return current.promise;
  }

  const attempt = { jobId, ownerToken, promise: cancel({ jobId, ownerToken }).then(() => undefined) };
  attempts.add(attempt);
  try {
    await attempt.promise;
  } catch (error) {
    attempts.delete(attempt);
    throw error;
  }
}
