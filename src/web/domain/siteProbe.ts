import { z } from 'zod';
import { siteProbeDetailSchema, siteProbeResultSchema, type SiteProbeDetail } from './operationsContracts.js';

const incomplete = '未收到测试结果，请先核对禁用模型';
const knownFailures = new Set([
  '站点不存在', '站点 ID 无效', '站点请求参数无效', '连接 ID 无效',
  '该站点没有可用的活跃账号', '该站点暂无已发现模型，请先刷新模型列表',
  '站点还有订阅账号，无法从普通连接页面更改整站设置', '演示模式只读，未保存任何修改',
]);

export function probeMessage(message?: string, status?: number) {
  if (message && knownFailures.has(message)) return message;
  return status ? `未收到测试结果（HTTP ${status}），请先核对禁用模型` : incomplete;
}

// reason 可能是完整上游响应。只解释可识别的原因，避免展示凭据。
function probeFailure(reason = '') {
  if (reason === '额度已用完') return reason;
  if (/响应延迟.*超过阈值/.test(reason)) return '超过最大延迟';
  if (/timeout|timed out|超时/i.test(reason)) return '请求超时';
  if (/模型不存在|no such model|unknown model|model not found/i.test(reason)) return '模型不存在';
  if (/凭据|missing credential|no.*token/i.test(reason)) return '缺少用于探测的凭据';
  if (/没有兼容的模型探测端点|no compatible.*endpoint/i.test(reason)) return '没有兼容的模型探测端点';
  if (/access denied|forbidden|permission|无权限/i.test(reason)) return '没有权限使用这个模型';
  if (/rate.?limit|too many request|请求过于频繁/i.test(reason)) return '请求过于频繁，请稍后再试';
  return '测试未通过';
}

function safeDetail(detail: SiteProbeDetail) {
  return detail.reason ? { ...detail, reason: probeFailure(detail.reason) } : detail;
}

export function readProbeResult(value: unknown) {
  const result = siteProbeResultSchema.parse(value);
  if (!result.success) return { success: false, error: probeMessage(result.error), details: [] };
  const details = result.details.map(safeDetail);
  const unsupported = details.filter(({ status }) => status === 'unsupported' || status === 'inconclusive');
  if (result.error || (result.probed !== undefined && result.probed !== details.length)
    || (result.unsupported !== undefined && result.unsupported !== unsupported.length)) throw new Error(incomplete);
  return { success: true, details };
}

const startSchema = z.object({
  modelsCount: z.number().int().positive(),
  modelsToProbe: z.array(z.string()).optional(),
});

/** 并发探测按完成时间上报，回执按原顺序排列。只有逐项对应才允许据此恢复模型。 */
export function siteProbeStream(onProgress: (tested: number, total: number, detail?: SiteProbeDetail) => void) {
  let total: number | undefined;
  let expected: Set<string> | undefined;
  const received = new Map<string, SiteProbeDetail>();
  let result: ReturnType<typeof readProbeResult> | undefined;
  const accept = (event: string, data: string) => {
    if (result || event === 'error') throw new Error(incomplete);
    if (event === 'start') {
      if (total !== undefined) throw new Error(incomplete);
      const { modelsCount, modelsToProbe } = startSchema.parse(JSON.parse(data));
      if (modelsToProbe) {
        expected = new Set(modelsToProbe);
        if (expected.size !== modelsCount || modelsToProbe.length !== modelsCount) throw new Error(incomplete);
      }
      total = modelsCount;
      onProgress(0, total);
    } else if (event === 'model') {
      const detail = safeDetail(siteProbeDetailSchema.parse(JSON.parse(data)));
      if (total === undefined || received.size >= total || received.has(detail.modelName)
        || (expected && !expected.has(detail.modelName))) throw new Error(incomplete);
      received.set(detail.modelName, detail);
      onProgress(received.size, total, detail);
    } else if (event === 'complete') {
      result = readProbeResult(JSON.parse(data));
      // 站点不可用等业务失败可在 start 前返回。
      if (!result.success) return;
      if (received.size !== total || result.details.length !== total) throw new Error(incomplete);
      for (const detail of result.details) {
        const progress = received.get(detail.modelName);
        if (!progress || progress.status !== detail.status || progress.latencyMs !== detail.latencyMs) throw new Error(incomplete);
        received.delete(detail.modelName);
      }
    }
  };
  return {
    accept,
    finish() {
      if (!result) throw new Error(incomplete);
      return result;
    },
  };
}
