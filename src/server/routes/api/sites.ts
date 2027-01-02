import type { FastifyReply } from 'fastify';
import { z } from 'zod';
import { adminAccountSchemas as schemas, siteProbeEventSchema, type SiteProbeEvent } from '../../../shared/adminAccountSchemas.js';
import { siteOperations } from '../../../shared/siteOperations.js';
import { requestError } from '../../contracts/adminHttp.js';
import type { prepareSiteProbe, ProbeSiteModelsResult } from '../../services/modelService.js';
import type { createSiteConfiguration } from '../../services/siteConfigurationService.js';
import type { bindAdminOperation } from './adminHttp.js';

const missing = { description: '站点不存在', schema: requestError };
const conflict = { description: '站点或连接已变更，或操作超出普通站点范围', schema: requestError };
const duplicate = {
  description: '地址与平台重复，或站点设置冲突',
  schema: requestError.extend({ existingSiteId: z.int().positive().optional() }),
};
const unavailable = { description: '站点或连接不满足操作条件', schema: requestError };

function operation<K extends keyof typeof siteOperations>(operationId: K) {
  return {
    ...siteOperations[operationId], operationId, action: 'sites.' + operationId, auth: 'admin' as const,
  };
}

function failure<const S extends 400 | 404 | 409 | 422>(status: S, code: string, message: string) {
  return { status, body: { code, message } };
}

function configurationError(result: Extract<Awaited<ReturnType<typeof createSiteConfiguration>>, { success: false }>) {
  switch (result.reason) {
    case 'duplicate': return { status: 409 as const, body: { code: 'DUPLICATE_SITE', message: result.error, existingSiteId: result.existingSiteId } };
    case 'not-found': return failure(404, 'SITE_NOT_FOUND', result.error);
    case 'conflict': return failure(409, 'SITE_CONFLICT', result.error);
    case 'undetected': return failure(400, 'PLATFORM_UNDETECTED', result.error);
    case 'invalid': return failure(400, 'INVALID_SITE', result.error);
    case 'create-failed': throw new Error('站点保存结果无法核实');
  }
}

type ProbeInput = z.output<typeof schemas.probeSite.body>;

async function prepare(id: number, { siteScope, ...options }: ProbeInput) {
  const { prepareSiteProbe } = await import('../../services/modelService.js');
  return prepareSiteProbe(id, { ...options, ordinaryOnly: siteScope === 'ordinary' });
}

function probeFailure(result: ProbeSiteModelsResult) {
  const message = result.error ?? '无法执行站点探测';
  if (result.conflict === 'shared_site') return failure(409, 'SITE_CONFLICT', message);
  if (result.conflict === 'not_found') return failure(404, 'SITE_NOT_FOUND', message);
  return failure(422, 'PROBE_UNAVAILABLE', message);
}

function summary({ scope, probed, unsupported, details }: ProbeSiteModelsResult) {
  return { scope, probed, unsupported, details };
}

type Prepared = Extract<Awaited<ReturnType<typeof prepareSiteProbe>>, { run: unknown }>;

async function streamProbe(reply: FastifyReply, prepared: Prepared) {
  const raw = reply.raw;
  if (raw.destroyed || raw.socket?.destroyed) return;
  const controller = new AbortController();
  const stop = () => controller.abort();
  raw.once('close', stop);
  reply.hijack();
  raw.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-store, no-transform',
    'X-Accel-Buffering': 'no',
  });
  const send = (event: SiteProbeEvent) => {
    if (controller.signal.aborted || raw.destroyed) return;
    const frame = siteProbeEventSchema.parse(event);
    raw.write(`event: ${frame.type}\ndata: ${JSON.stringify(frame)}\n\n`);
  };
  try {
    const result = await prepared.run(controller.signal, send);
    if (result.success) send({ type: 'complete', result: summary(result) });
    else send({ type: 'error', ...probeFailure(result).body });
  } catch {
    send({ type: 'error', code: 'PROBE_FAILED', message: '未收到测试结果，请先核对禁用模型' });
  } finally {
    raw.off('close', stop);
    if (!raw.destroyed) raw.end();
  }
}

// 注册和生成文档时不连接数据库。服务在通过身份与参数校验后才加载。
export function bindSiteOperations(bind: typeof bindAdminOperation) {
  return [
    bind({
      ...operation('listSites'), query: schemas.listSites.query,
      responses: { 200: { description: '站点及美元余额与订阅摘要', schema: schemas.listSites.response } },
    }, async () => {
      const { readAdminSites } = await import('../../services/adminSiteService.js');
      return { status: 200, body: await readAdminSites() };
    }),
    bind({
      ...operation('getSite'), params: schemas.getSite.params,
      responses: { 200: { description: '站点详情，不含代理与请求头凭据', schema: schemas.getSite.response }, 404: missing },
    }, async ({ params }) => {
      const { readAdminSites } = await import('../../services/adminSiteService.js');
      const [site] = await readAdminSites(params.id);
      return site ? { status: 200, body: site } : failure(404, 'SITE_NOT_FOUND', '站点不存在');
    }),
    bind({
      ...operation('listCheckinPresets'), query: schemas.listCheckinPresets.query,
      responses: { 200: { description: '签到预设与自动化方式', schema: schemas.listCheckinPresets.response } },
    }, async () => {
      const { listCheckinPresets } = await import('../../services/checkinPresets/index.js');
      return { status: 200, body: listCheckinPresets() };
    }),
    bind({
      ...operation('detectSiteCheckin'), params: schemas.detectSiteCheckin.params,
      responses: { 200: { description: '只读检测结果，不执行签到', schema: schemas.detectSiteCheckin.response }, 404: missing, 409: conflict, 422: unavailable },
    }, async ({ params }) => {
      const { detectSiteCheckin } = await import('../../services/checkinDetectionService.js');
      const result = await detectSiteCheckin(params.id, { force: true });
      if (result.success) return { status: 200, body: result.detection };
      if (result.statusCode === 404) return failure(404, 'SITE_NOT_FOUND', result.error);
      if (result.statusCode === 409) return failure(409, 'SITE_CONFLICT', result.error);
      return failure(422, 'CHECKIN_DETECTION_UNAVAILABLE', result.error);
    }),
    bind({
      ...operation('detectSite'), body: schemas.detectSite.body,
      responses: { 200: { description: '站点平台及可选初始化预设', schema: schemas.detectSite.response } },
    }, async ({ body }) => {
      const { detectSite } = await import('../../services/siteDetector.js');
      const result = await detectSite(body.url);
      return result ? { status: 200, body: result } : failure(400, 'PLATFORM_UNDETECTED', '无法自动识别平台类型，请手动选择');
    }),
    bind({
      ...operation('createSite'), body: schemas.createSite.body,
      responses: { 201: { description: '已保存的站点 ID 和生效预设', schema: schemas.createSite.response }, 409: duplicate, 404: missing },
    }, async ({ body }) => {
      const { createSiteConfiguration } = await import('../../services/siteConfigurationService.js');
      const result = await createSiteConfiguration(body);
      if (!result.success) return configurationError(result);
      const { id, initializationPresetId, checkinPreset } = result.data;
      return { status: 201, body: { id, initializationPresetId: initializationPresetId ?? null, checkinPreset } };
    }),
    bind({
      ...operation('patchSite'), params: schemas.patchSite.params, body: schemas.patchSite.body,
      responses: { 200: { description: '站点 ID 和生效状态', schema: schemas.patchSite.response }, 404: missing, 409: duplicate },
    }, async ({ params, body }) => {
      const { updateOauthProviderSite, updateSiteConfiguration } = await import('../../services/siteConfigurationService.js');
      const result = body.scope === 'oauth'
        ? await updateOauthProviderSite(params.id, body)
        : await updateSiteConfiguration(params.id, body, true);
      if (!result.success) return configurationError(result);
      const { id, status } = result.data;
      if (status !== 'active' && status !== 'disabled') throw new Error('站点状态无效');
      return { status: 200, body: { id, status } } as const;
    }),
    bind({
      ...operation('probeSite'), params: schemas.probeSite.params, body: schemas.probeSite.body,
      responses: { 200: { description: '探测结果和逐项详情', schema: schemas.probeSite.response }, 404: missing, 409: conflict, 422: unavailable },
    }, async ({ params, body }) => {
      const prepared = await prepare(params.id, body);
      if (!('run' in prepared)) return probeFailure(prepared);
      const result = await prepared.run();
      return result.success ? { status: 200, body: summary(result) } : probeFailure(result);
    }),
    bind({
      ...operation('streamSiteProbe'), params: schemas.streamSiteProbe.params, body: schemas.streamSiteProbe.body,
      responses: {
        200: { description: '逐帧 SSE，以 complete 或 error 结束。断流后核实状态，禁止自动重发', schema: schemas.streamSiteProbe.event, stream: true },
        404: missing, 409: conflict, 422: unavailable,
      },
    }, async ({ params, body }) => {
      const prepared = await prepare(params.id, body);
      if (!('run' in prepared)) return probeFailure(prepared);
      return { status: 200, stream: reply => streamProbe(reply, prepared) };
    }),
  ];
}
