import { adminAccountSchemas, siteProbeEventSchema } from '../../shared/adminAccountSchemas.js';
import type { SiteProbeDetail } from './operationsContracts.js';

const incomplete = '未收到测试结果，请先核对禁用模型';
const knownFailures = new Set([
  '站点已禁用', '指定的模型不在可用列表中', '站点不存在', '站点 ID 无效', '站点请求参数无效', '连接 ID 无效',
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

type Scope = 'single' | 'all';

export function readProbeResult(value: unknown, scope: Scope) {
  const result = adminAccountSchemas.probeSite.response.parse(value);
  if (result.scope !== scope || !result.probed || (scope === 'single' && result.probed !== 1)) throw new Error(incomplete);
  return { ...result, details: result.details.map(safeDetail) };
}

/** 逐项核对进度和汇总。只有收到完整的终态，才允许据此恢复模型。 */
export function siteProbeStream(scope: Scope, onProgress: (tested: number, total: number, detail?: SiteProbeDetail) => void) {
  let expected: Set<string> | undefined;
  const received = new Map<string, SiteProbeDetail>();
  const disabled = new Set<string>();
  let result: ReturnType<typeof readProbeResult> | undefined;
  const accept = (event: string, data: string) => {
    const frame = siteProbeEventSchema.parse(JSON.parse(data));
    if (result || frame.type !== event || frame.type === 'error') throw new Error(incomplete);
    if (frame.type === 'start') {
      if (expected || frame.scope !== scope || !frame.modelsCount) throw new Error(incomplete);
      expected = new Set(frame.modelsToProbe);
      if (expected.size !== frame.modelsCount || frame.modelsToProbe.length !== frame.modelsCount) throw new Error(incomplete);
      onProgress(0, expected.size);
      return;
    }
    if (!expected) throw new Error(incomplete);
    if (frame.type === 'model') {
      const { type: _type, latencyExceeded: _exceeded, ...raw } = frame;
      if (received.has(raw.modelName) || !expected.has(raw.modelName)) throw new Error(incomplete);
      const detail = safeDetail(raw);
      received.set(detail.modelName, detail);
      onProgress(received.size, expected.size, detail);
    } else if (frame.type === 'action') {
      const status = received.get(frame.modelName)?.status;
      if ((status !== 'unsupported' && status !== 'inconclusive') || disabled.has(frame.modelName)) throw new Error(incomplete);
      disabled.add(frame.modelName);
    } else {
      result = readProbeResult(frame.result, scope);
      if (received.size !== expected.size || result.probed !== expected.size || disabled.size !== result.unsupported) throw new Error(incomplete);
      for (const detail of result.details) {
        const progress = received.get(detail.modelName);
        if (!progress || progress.status !== detail.status || progress.latencyMs !== detail.latencyMs) throw new Error(incomplete);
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
