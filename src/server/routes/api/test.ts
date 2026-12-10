import type { FastifyInstance } from 'fastify';
import { randomUUID } from 'node:crypto';
import { JOB_TTL_MS, JOB_CLEANUP_INTERVAL_MS, jobs, cleanupExpiredJobs, validateProxyEnvelope,
  validateLegacyPayload, convertLegacyPayloadToEnvelope, runJob, sendBufferedEnvelope, sendStreamingEnvelope,
  type ProxyTestEnvelope, type TestChatRequestBody, type TestProxyJob } from '../../services/proxyTestService.js';

export async function testRoutes(app: FastifyInstance) {
  const cleanupTimer = setInterval(cleanupExpiredJobs, JOB_CLEANUP_INTERVAL_MS);
  cleanupTimer.unref();

  app.addHook('onClose', async () => {
    clearInterval(cleanupTimer);
  });

  app.post<{ Body: ProxyTestEnvelope }>(
    '/api/test/proxy',
    async (request, reply) => {
      const envelope = validateProxyEnvelope(request.body || {}, reply);
      if (!envelope) return;
      return sendBufferedEnvelope(envelope, reply, false, request);
    },
  );

  app.post<{ Body: ProxyTestEnvelope }>(
    '/api/test/proxy/stream',
    async (request, reply) => {
      const envelope = validateProxyEnvelope(request.body || {}, reply);
      if (!envelope) return;
      return sendStreamingEnvelope(envelope, request, reply, true);
    },
  );

  app.post<{ Body: ProxyTestEnvelope }>(
    '/api/test/proxy/jobs',
    async (request, reply) => {
      const envelope = validateProxyEnvelope(request.body || {}, reply);
      if (!envelope) return;

      const now = Date.now();
      const jobId = randomUUID();
      const job: TestProxyJob = {
        id: jobId,
        status: 'pending',
        envelope,
        controller: null,
        createdAt: now,
        updatedAt: now,
        expiresAt: now + JOB_TTL_MS,
      };

      jobs.set(jobId, job);
      void runJob(jobId);

      return reply.code(202).send({
        jobId,
        status: job.status,
        createdAt: new Date(job.createdAt).toISOString(),
        expiresAt: new Date(job.expiresAt).toISOString(),
      });
    },
  );

  app.get<{ Params: { jobId: string } }>(
    '/api/test/proxy/jobs/:jobId',
    async (request, reply) => {
      const job = jobs.get(request.params.jobId);
      if (!job) {
        return reply.code(404).send({ error: { message: 'job not found', type: 'not_found' } });
      }

      return reply.send({
        jobId: job.id,
        status: job.status,
        result: job.result,
        error: job.error,
        createdAt: new Date(job.createdAt).toISOString(),
        updatedAt: new Date(job.updatedAt).toISOString(),
        expiresAt: new Date(job.expiresAt).toISOString(),
      });
    },
  );

  app.delete<{ Params: { jobId: string } }>(
    '/api/test/proxy/jobs/:jobId',
    async (request, reply) => {
      const job = jobs.get(request.params.jobId);
      if (!job) {
        return reply.code(404).send({ error: { message: 'job not found', type: 'not_found' } });
      }

      if (job.status === 'pending' && job.controller) {
        try {
          job.controller.abort();
        } catch {
          // no-op
        }
      }

      jobs.delete(request.params.jobId);
      return reply.send({ success: true });
    },
  );

  app.post<{ Body: TestChatRequestBody }>(
    '/api/test/chat',
    async (request, reply) => {
      const payload = validateLegacyPayload(request.body || {}, reply);
      if (!payload) return;
      return sendBufferedEnvelope(convertLegacyPayloadToEnvelope(payload, false), reply, false, request);
    },
  );

  app.post<{ Body: TestChatRequestBody }>(
    '/api/test/chat/stream',
    async (request, reply) => {
      const payload = validateLegacyPayload(request.body || {}, reply);
      if (!payload) return;
      return sendStreamingEnvelope(convertLegacyPayloadToEnvelope(payload, true), request, reply, true);
    },
  );

  app.post<{ Body: TestChatRequestBody }>(
    '/api/test/chat/jobs',
    async (request, reply) => {
      const payload = validateLegacyPayload(request.body || {}, reply);
      if (!payload) return;

      const envelope = convertLegacyPayloadToEnvelope(payload, false);
      const now = Date.now();
      const jobId = randomUUID();
      const job: TestProxyJob = {
        id: jobId,
        status: 'pending',
        envelope,
        controller: null,
        createdAt: now,
        updatedAt: now,
        expiresAt: now + JOB_TTL_MS,
      };

      jobs.set(jobId, job);
      void runJob(jobId);

      return reply.code(202).send({
        jobId,
        status: job.status,
        createdAt: new Date(job.createdAt).toISOString(),
        expiresAt: new Date(job.expiresAt).toISOString(),
      });
    },
  );

  app.get<{ Params: { jobId: string } }>(
    '/api/test/chat/jobs/:jobId',
    async (request, reply) => {
      const job = jobs.get(request.params.jobId);
      if (!job) {
        return reply.code(404).send({ error: { message: 'job not found', type: 'not_found' } });
      }

      return reply.send({
        jobId: job.id,
        status: job.status,
        result: job.result,
        error: job.error,
        createdAt: new Date(job.createdAt).toISOString(),
        updatedAt: new Date(job.updatedAt).toISOString(),
        expiresAt: new Date(job.expiresAt).toISOString(),
      });
    },
  );

  app.delete<{ Params: { jobId: string } }>(
    '/api/test/chat/jobs/:jobId',
    async (request, reply) => {
      const job = jobs.get(request.params.jobId);
      if (!job) {
        return reply.code(404).send({ error: { message: 'job not found', type: 'not_found' } });
      }

      if (job.status === 'pending' && job.controller) {
        try {
          job.controller.abort();
        } catch {
          // no-op
        }
      }

      jobs.delete(request.params.jobId);
      return reply.send({ success: true });
    },
  );
}
