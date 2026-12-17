import { eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { buildCheckinConfig, inferCheckinPreset, parseSiteCheckinConfig, type CheckinPresetId, type CustomCheckinConfig } from '../shared/siteCheckin.js';
import { readRawCheckinStatus } from './customCheckinService.js';

export type CheckinDetectionResult =
  | { ok: true; preset: CheckinPresetId; presetName: string; statusPath: string; claimPath: string; config: CustomCheckinConfig }
  | { ok: false; message: string };

const PRESET_NAMES: Record<CheckinPresetId, string> = {
  panel: '面板签到',
  custom: '自定义活动签到',
  redeem: '兑换签到',
  signin: '每日签到',
  claim: '每日领取',
  perks: '福利签到',
};

/**
 * Reads the status endpoint once with the account's own web session and turns
 * the response shape into a deterministic rule set, so adding a connection only
 * needs the two endpoints instead of hand-written response mappings.
 */
export async function detectSiteCheckinConfig(input: {
  siteId: number;
  accountId: number;
  statusPath: string;
  claimPath: string;
}): Promise<CheckinDetectionResult> {
  const rows = await db.select().from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, input.accountId)).all();
  const row = rows[0];
  if (!row || row.sites.id !== input.siteId) return { ok: false, message: '账号不属于该站点' };
  if (row.sites.status === 'disabled') return { ok: false, message: '站点已禁用' };
  let status: Record<string, unknown>;
  try {
    status = await readRawCheckinStatus({
      site: row.sites,
      account: row.accounts,
      statusPath: input.statusPath,
      claimPath: input.claimPath,
    });
  } catch (error) {
    const message = error instanceof Error && error.message ? error.message : '读取签到状态失败';
    return { ok: false, message };
  }
  const preset = inferCheckinPreset(status);
  if (!preset) return { ok: false, message: '无法识别该站点的签到响应，请检查状态接口路径' };
  let config: CustomCheckinConfig;
  try {
    config = parseSiteCheckinConfig(buildCheckinConfig(preset, input.statusPath, input.claimPath)) as CustomCheckinConfig;
  } catch {
    return { ok: false, message: '签到接口路径无效' };
  }
  return {
    ok: true,
    preset,
    presetName: PRESET_NAMES[preset],
    statusPath: config.statusRequest?.path ?? input.statusPath,
    claimPath: config.claimRequest.path,
    config,
  };
}
