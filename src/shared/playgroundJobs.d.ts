/**
 * 页面离开或主动停止时，先停读。网络断线只退订，不调用本函数。
 * @typedef {{kind: 'foreground'} | {kind: 'page-owned', jobId: string, ownerToken: string} |
 *   {kind: 'recovered', jobId: string} | {kind: 'background', taskId: string}} PlaygroundOwnership
 * @param {PlaygroundOwnership} execution
 * @param {AbortController} reader
 * @param {(input: {jobId: string, ownerToken: string}) => Promise<unknown>} cancel
 */
export function stopPlaygroundExecution(execution: PlaygroundOwnership, reader: AbortController, cancel: (input: {
    jobId: string;
    ownerToken: string;
}) => Promise<unknown>): Promise<void>;
export const playgroundRequestSchema: z.ZodObject<{
    path: z.ZodString;
    method: z.ZodOptional<z.ZodEnum<{
        POST: "POST";
        GET: "GET";
        DELETE: "DELETE";
    }>>;
    requestKind: z.ZodOptional<z.ZodEnum<{
        json: "json";
        multipart: "multipart";
        empty: "empty";
    }>>;
    stream: z.ZodOptional<z.ZodBoolean>;
    jobMode: z.ZodOptional<z.ZodBoolean>;
    rawMode: z.ZodOptional<z.ZodBoolean>;
    downstreamKeyId: z.ZodOptional<z.ZodInt>;
    forcedChannelId: z.ZodOptional<z.ZodNullable<z.ZodInt>>;
    jsonBody: z.ZodOptional<z.ZodUnknown>;
    rawJsonText: z.ZodOptional<z.ZodString>;
    multipartFields: z.ZodOptional<z.ZodRecord<z.ZodString, z.ZodString>>;
    multipartFiles: z.ZodOptional<z.ZodArray<z.ZodObject<{
        field: z.ZodString;
        name: z.ZodString;
        mimeType: z.ZodString;
        dataUrl: z.ZodString;
    }, z.core.$strict>>>;
}, z.core.$strict>;
export const playgroundLookupSchema: z.ZodObject<{
    jobId: z.ZodUUID;
}, z.core.$strict>;
export const playgroundSubscriptionSchema: z.ZodObject<{
    jobId: z.ZodUUID;
    afterRevision: z.ZodOptional<z.ZodInt>;
}, z.core.$strict>;
export const playgroundCancellationSchema: z.ZodObject<{
    jobId: z.ZodUUID;
    ownerToken: z.ZodUUID;
}, z.core.$strict>;
export const playgroundSnapshotSchema: z.ZodObject<{
    jobId: z.ZodUUID;
    revision: z.ZodInt;
    createdAt: z.ZodISODateTime;
    updatedAt: z.ZodISODateTime;
    expiresAt: z.ZodISODateTime;
    status: z.ZodEnum<{
        pending: "pending";
        succeeded: "succeeded";
        incomplete: "incomplete";
        failed: "failed";
        cancelled: "cancelled";
        expired: "expired";
    }>;
    message: z.ZodOptional<z.ZodString>;
}, z.core.$strict>;
/**
 * 页面离开或主动停止时，先停读。网络断线只退订，不调用本函数。
 */
export type PlaygroundOwnership = {
    kind: "foreground";
} | {
    kind: "page-owned";
    jobId: string;
    ownerToken: string;
} | {
    kind: "recovered";
    jobId: string;
} | {
    kind: "background";
    taskId: string;
};
import { z } from 'zod';
