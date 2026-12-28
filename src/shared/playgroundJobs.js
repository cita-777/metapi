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

/**
 * 页面离开或主动停止时，先停读。网络断线只退订，不调用本函数。
 * @typedef {{kind: 'foreground'} | {kind: 'page-owned', jobId: string, ownerToken: string} |
 *   {kind: 'recovered', jobId: string} | {kind: 'background', taskId: string}} PlaygroundOwnership
 * @param {PlaygroundOwnership} execution
 * @param {AbortController} reader
 * @param {(input: {jobId: string, ownerToken: string}) => Promise<unknown>} cancel
 */
export async function stopPlaygroundExecution(execution, reader, cancel) {
  if (reader.signal.aborted) return;
  reader.abort();
  if (execution.kind === 'page-owned') await cancel({ jobId: execution.jobId, ownerToken: execution.ownerToken });
}
