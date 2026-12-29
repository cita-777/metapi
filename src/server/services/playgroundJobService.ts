import { randomUUID } from 'node:crypto';
import type { z } from 'zod';
import {
  playgroundCancellationSchema, playgroundLookupSchema, playgroundSubscriptionSchema,
  type playgroundSnapshotSchema,
} from '../../shared/playgroundJobs.js';
import { adminSessionSignal } from './adminCredentialService.js';
import { AdminOperationError, parseAdminInput } from './adminOperationGuard.js';
import { executePlaygroundRequest, preparePlaygroundRequest, type PlaygroundOutcome } from './playgroundExecutionService.js';
import { JOB_TTL_MS } from './proxyTestService.js';

type Snapshot = Readonly<z.infer<typeof playgroundSnapshotSchema>>;
type Listener = (snapshot: Snapshot) => void | Promise<void>;
type Job = {
  snapshot: Snapshot;
  ownerToken: string;
  controller: AbortController | null;
  listeners: Set<Listener>;
  expiry: NodeJS.Timeout;
  result?: unknown;
};

// 每个服务实例持有一个管理器，关闭时 dispose。与独立后台任务分开存放。
export class PlaygroundJobManager {
  private readonly jobs = new Map<string, Job>();
  private closed = false;

  start(input: unknown) {
    if (this.closed) throw new AdminOperationError('CONFLICT', '测试任务不存在或已过期');
    const envelope = preparePlaygroundRequest(input);
    const jobId = randomUUID();
    const now = Date.now();
    const createdAt = new Date(now).toISOString();
    const controller = new AbortController();
    const job: Job = {
      snapshot: Object.freeze({
        jobId, revision: 1, status: 'pending', createdAt, updatedAt: createdAt,
        expiresAt: new Date(now + JOB_TTL_MS).toISOString(),
      }),
      controller, ownerToken: randomUUID(), listeners: new Set(),
      expiry: setTimeout(() => this.expire(jobId), JOB_TTL_MS).unref(),
    };
    this.jobs.set(jobId, job);
    void executePlaygroundRequest(envelope, controller.signal).then(
      (outcome) => this.finish(job, outcome),
      (error) => this.finish(job, {
        status: 'failed', message: error instanceof AdminOperationError ? error.message : '代理请求失败',
      }),
    );
    // 所有权凭证只随创建响应返回一次，不进入快照、订阅参数或事件。
    return { snapshot: job.snapshot, ownership: { kind: 'page-owned' as const, jobId, ownerToken: job.ownerToken } };
  }

  read(input: unknown) {
    const { jobId } = parseAdminInput(playgroundLookupSchema, input);
    const { snapshot, result } = this.lookup(jobId);
    return { snapshot, result };
  }

  subscribe(input: unknown, connection: AbortSignal, listener: Listener, onComplete?: () => void) {
    const { jobId, afterRevision = 0 } = parseAdminInput(playgroundSubscriptionSchema, input);
    const job = this.lookup(jobId);
    if (afterRevision > job.snapshot.revision) throw new AdminOperationError('INVALID_INPUT', '请求参数无效');
    const signal = AbortSignal.any([connection, adminSessionSignal()]);
    let last = afterRevision;
    const unsubscribe = () => {
      signal.removeEventListener('abort', unsubscribe);
      job.listeners.delete(deliver);
    };
    const deliver = (snapshot: Snapshot) => {
      if (signal.aborted || !job.listeners.has(deliver)) return;
      const terminal = snapshot.status !== 'pending';
      if (terminal) unsubscribe();
      if (snapshot.revision > last) {
        last = snapshot.revision;
        try { Promise.resolve(listener(snapshot)).catch(unsubscribe); } catch { unsubscribe(); }
      }
      if (terminal) onComplete?.();
    };
    if (!signal.aborted) {
      job.listeners.add(deliver);
      signal.addEventListener('abort', unsubscribe, { once: true });
      deliver(job.snapshot);
    }
    return unsubscribe;
  }

  cancel(input: unknown) {
    const { jobId, ownerToken } = parseAdminInput(playgroundCancellationSchema, input);
    const job = this.lookup(jobId);
    if (job.ownerToken !== ownerToken) throw new AdminOperationError('FORBIDDEN', '只能取消本页创建的测试任务');
    this.finish(job, { status: 'cancelled' });
    return job.snapshot;
  }

  dispose() {
    this.closed = true;
    for (const id of this.jobs.keys()) this.expire(id);
  }

  private lookup(jobId: string) {
    const job = this.jobs.get(jobId);
    if (job && Date.parse(job.snapshot.expiresAt) <= Date.now()) this.expire(jobId);
    else if (job) return job;
    throw new AdminOperationError('NOT_FOUND', '测试任务不存在或已过期');
  }

  private expire(jobId: string) {
    const job = this.jobs.get(jobId);
    if (!job) return;
    this.jobs.delete(jobId);
    clearTimeout(job.expiry);
    this.finish(job, { status: 'expired' });
  }

  private finish(job: Job, outcome: PlaygroundOutcome | { status: 'failed'; message: string } | { status: 'cancelled' | 'expired' }) {
    if (job.snapshot.status !== 'pending') return;
    const now = Date.now();
    const ttl = outcome.status === 'cancelled' ? 30_000 : JOB_TTL_MS;
    clearTimeout(job.expiry);
    if (outcome.status !== 'expired') job.expiry = setTimeout(() => this.expire(job.snapshot.jobId), ttl).unref();
    const controller = job.controller;
    job.controller = null;
    job.result = 'result' in outcome ? outcome.result : undefined;
    job.snapshot = Object.freeze({
      ...job.snapshot, revision: job.snapshot.revision + 1, status: outcome.status,
      ...(outcome.status === 'failed' && { message: outcome.message }),
      updatedAt: new Date(now).toISOString(), expiresAt: new Date(outcome.status === 'expired' ? now : now + ttl).toISOString(),
    });
    if (outcome.status === 'cancelled' || outcome.status === 'expired') controller?.abort();
    for (const deliver of job.listeners) deliver(job.snapshot);
  }
}
