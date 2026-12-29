import { z } from 'zod';
import { batchIdsSchema } from './batchWrite.js';

// 站内客户端与脚本注册共用方法和地址。正文、回执按同名的 adminAccountSchemas 校验。
export const siteOperations = {
  listSites: { method: 'GET', path: '/api/sites' },
  getSite: { method: 'GET', path: '/api/sites/{id}' },
  listCheckinPresets: { method: 'GET', path: '/api/checkin-presets' },
  detectSiteCheckin: { method: 'POST', path: '/api/sites/{id}/checkin-detections' },
  detectSite: { method: 'POST', path: '/api/site-detections' },
  createSite: { method: 'POST', path: '/api/sites' },
  patchSite: { method: 'PATCH', path: '/api/sites/{id}' },
  probeSite: { method: 'POST', path: '/api/sites/{id}/probes' },
  streamSiteProbe: { method: 'POST', path: '/api/sites/{id}/probes/stream' },
} as const;

const id = z.int().positive();
const models = z.array(z.string().trim().min(1));
export const siteIdSchema = z.strictObject({ id });
export const siteBatchSchema = z.strictObject({
  ids: batchIdsSchema,
  action: z.enum(['enable', 'disable', 'delete', 'enableSystemProxy', 'disableSystemProxy']),
  scope: z.literal('ordinary'),
});
export const siteModelsSchema = z.strictObject({ siteId: id, models });
export const replaceSiteModelsSchema = siteModelsSchema.extend({ scope: z.enum(['ordinary', 'all']) });
