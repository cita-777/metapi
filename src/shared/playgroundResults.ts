import { z } from 'zod';
import { playgroundCancellationSchema, playgroundSnapshotSchema } from './playgroundJobs.js';

// 测试台可承载不同协议的 JSON。元数据固定，结果正文由相应协议的消费者解释。
const json = z.preprocess(value => value, z.json());
const status = z.enum(['succeeded', 'incomplete']);

export const playgroundOutcomeSchema = z.strictObject({ status, result: json });
export const playgroundFrameSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('event'), payload: json }),
  z.strictObject({ type: z.literal('end'), status }),
]);
export const playgroundCreatedSchema = z.strictObject({
  snapshot: playgroundSnapshotSchema,
  ownership: playgroundCancellationSchema.extend({ kind: z.literal('page-owned') }),
}).refine(({ snapshot, ownership }) =>
  snapshot.jobId === ownership.jobId && snapshot.status === 'pending' && snapshot.revision === 1);

export const playgroundDetailSchema = z.strictObject({
  snapshot: playgroundSnapshotSchema,
  result: json.optional(),
}).refine(({ snapshot, result }) => status.safeParse(snapshot.status).success === (result !== undefined));

export type PlaygroundSnapshot = z.output<typeof playgroundSnapshotSchema>;
