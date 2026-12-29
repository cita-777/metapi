import { playgroundRequestSchema } from '../../shared/playgroundJobs.js';
import { getRuntimeResponseReader } from '../proxy-core/executors/types.js';
import { matchingConversationEndpoint } from '../proxy-core/originalContent.js';
import { originalJsonFailure } from '../proxy-core/originalResponse.js';
import { createOriginalStreamObserver } from '../proxy-core/originalStreamObserver.js';
import { cancelReaderOnAbort } from '../shared/async.js';
import { isNonEmptyString, isRecord, parseRecordOrEmpty } from '../shared/values.js';
import { hasBlockingFeedback, normalizeStopReason } from '../transformers/shared/normalized.js';
import { adminSessionSignal } from './adminCredentialService.js';
import { AdminOperationError, parseAdminInput } from './adminOperationGuard.js';
import { normalizeProxyEnvelope, openTestProxyResponse, readTestProxyResponse, UpstreamProxyError, type ValidatedProxyTestEnvelope } from './proxyTestService.js';

export type PlaygroundOutcome = { status: 'succeeded' | 'incomplete'; result: unknown };
type StreamWriter = (bytes: Uint8Array, signal: AbortSignal, events: readonly unknown[]) => void | Promise<void>;

// 下游断开时可能永远等不到下一次 drain。每次写完都移除监听，避免长流积累等待者。
async function writeChunk(write: StreamWriter, bytes: Uint8Array, signal: AbortSignal, events: unknown[]) {
  const pending = write(bytes, signal, events);
  if (!pending) return;
  await new Promise<void>((resolve, reject) => {
    const abort = () => reject(signal.reason);
    if (signal.aborted) abort();
    else signal.addEventListener('abort', abort, { once: true });
    void pending.then(resolve, reject).finally(() => signal.removeEventListener('abort', abort));
  });
}

function expectedChoices(envelope: ValidatedProxyTestEnvelope) {
  const body = envelope.rawJsonText ? parseRecordOrEmpty(envelope.rawJsonText) : envelope.jsonBody;
  const n = isRecord(body) ? body.n : undefined;
  return typeof n === 'number' && Number.isSafeInteger(n) && n > 0 ? n : 1;
}

// 级联代理可能以 HTTP 200 返回错误结束的候选。只看协议字段，不检查工具结果里的同名字段。
function hasFailedStop(protocol: string, value: unknown) {
  if (protocol === 'gemini') {
    const failed = (event: unknown) => isRecord(event) && Array.isArray(event.candidates)
      && event.candidates.some(candidate => isRecord(candidate) && normalizeStopReason(candidate.finishReason) === 'error');
    return Array.isArray(value) ? value.some(failed) : failed(value);
  }
  if (!isRecord(value)) return false;
  if (protocol === 'messages') {
    return normalizeStopReason(value.stop_reason) === 'error'
      || (isRecord(value.delta) && normalizeStopReason(value.delta.stop_reason) === 'error');
  }
  return protocol === 'chat' && Array.isArray(value.choices)
    && value.choices.some(choice => isRecord(choice) && normalizeStopReason(choice.finish_reason) === 'error');
}

// JSON 只说明请求有了回执。生成仍需协议自己的结束证据，压缩与计数没有生成终帧。
function finishedJsonConversation(
  { protocol, endpoint }: NonNullable<ReturnType<typeof matchingConversationEndpoint>>,
  value: unknown,
  envelope: ValidatedProxyTestEnvelope,
) {
  if (endpoint.endsWith('/compact') || endpoint === ':countTokens') return true;
  if (!isRecord(value)) return false;
  if (protocol === 'responses') return value.status === 'completed' || value.status === 'incomplete';
  if (protocol === 'messages') return isNonEmptyString(value.stop_reason);
  if (protocol === 'gemini') {
    const { candidates = [] } = value;
    if (!Array.isArray(candidates)) return false;
    if (!candidates.length) return hasBlockingFeedback(value.promptFeedback);
    return candidates.every((candidate) => isRecord(candidate) && isNonEmptyString(candidate.finishReason));
  }
  if (!Array.isArray(value.choices)) return false;
  const indices = new Set<number>();
  for (const [position, choice] of value.choices.entries()) {
    if (!isRecord(choice) || !normalizeStopReason(choice.finish_reason)) return false;
    const index = choice.index ?? position;
    if (typeof index !== 'number' || !Number.isSafeInteger(index) || index < 0 || indices.has(index)) return false;
    indices.add(index);
  }
  return indices.size >= expectedChoices(envelope);
}

export function preparePlaygroundRequest(input: unknown) {
  const body = parseAdminInput(playgroundRequestSchema, input);
  const envelope = normalizeProxyEnvelope(body, () => null);
  if (!envelope) throw new AdminOperationError('INVALID_INPUT', '请求参数无效');
  // 路径中的点段不能在回环 fetch 时被重新解析为管理接口。
  const path = envelope.path.split('?', 1)[0];
  const url = new URL(envelope.path, 'http://127.0.0.1');
  if (url.pathname !== path || path.includes('\\') || [...url.searchParams.keys()].some((key) =>
    /^(?:key|api[-_]?key|access_token|token|authorization|x-goog-api-key)$/i.test(key))) {
    throw new AdminOperationError('INVALID_INPUT', '请求参数无效');
  }
  return envelope;
}

async function readStream(
  envelope: ValidatedProxyTestEnvelope,
  response: Awaited<ReturnType<typeof openTestProxyResponse>>,
  signal: AbortSignal,
  array: boolean,
  write?: StreamWriter,
): Promise<PlaygroundOutcome> {
  const endpoint = matchingConversationEndpoint(envelope.path, envelope.path);
  const reader = getRuntimeResponseReader(response);
  if (!reader) throw new AdminOperationError('UPSTREAM_FAILED', '上游流式响应缺少正文');
  cancelReaderOnAbort(reader, signal);
  try {
    if (!endpoint) throw new AdminOperationError('UPSTREAM_FAILED', '流式响应已中断');
    let incomplete = false;
    let rejected = false;
    // 一个网络块可能没有完整事件，也可能有多个。只把已解析的业务事件交给页面，原始错误体不外发。
    const events: unknown[] = [];
    const observer = createOriginalStreamObserver(endpoint.protocol, array, (payload, failed) => {
      // message_stop 等收尾帧不能覆盖先前的失败，失败帧本身也不发给页面。
      rejected ||= !!failed || hasFailedStop(endpoint.protocol, payload);
      if (rejected) return;
      if (write) events.push(payload);
      if (endpoint.protocol === 'responses' && isRecord(payload) && payload.type === 'response.incomplete') incomplete = true;
    }, expectedChoices(envelope));
    // 前台流逐块传送并等待下游可写，临时作业才保留最终内容供按编号读取。
    const chunks: Uint8Array[] = [];
    let interrupted = false;
    while (!rejected) {
      // 只有读取异常可以沿用已确认的终帧。取消和写出失败仍须向调用方报告。
      let part;
      try {
        part = await reader.read();
      } catch {
        interrupted = true;
      }
      signal.throwIfAborted();
      if (!part || part.done) break;
      observer.push(part.value);
      if (observer.hasGap) break;
      if (write) await writeChunk(write, part.value, signal, events.splice(0));
      else chunks.push(part.value);
    }
    if (!observer.finish({ interrupted }).confirmed || observer.hasGap || rejected) {
      throw new AdminOperationError('UPSTREAM_FAILED', '流式响应已中断');
    }
    if (write && events.length) await writeChunk(write, new Uint8Array(), signal, events);
    return {
      status: incomplete ? 'incomplete' : 'succeeded',
      result: write ? null : { raw: Buffer.concat(chunks).toString('utf8') },
    };
  } finally {
    try { await reader.cancel(); } catch { /* 已中断 */ }
    reader.releaseLock();
  }
}

export async function executePlaygroundRequest(
  envelope: ValidatedProxyTestEnvelope, signal: AbortSignal, write?: StreamWriter,
): Promise<PlaygroundOutcome> {
  try {
    const response = await openTestProxyResponse(envelope, signal, envelope.stream);
    if (signal.aborted || !response.ok) {
      await response.body?.cancel().catch(() => {});
      const code = response.status === 403 ? 'FORBIDDEN' : response.status === 404 ? 'NOT_FOUND'
        : response.status === 429 ? 'RATE_LIMITED' : 'UPSTREAM_FAILED';
      throw new AdminOperationError(code, `上游请求失败（HTTP ${response.status}）`);
    }
    const type = response.headers.get('content-type')?.toLowerCase() ?? '';
    const array = envelope.path.includes(':streamGenerateContent') && type.includes('application/json');
    if (array || type.includes('text/event-stream')) return await readStream(envelope, response, signal, array, write);
    const result = await readTestProxyResponse(envelope, response, signal);
    signal.throwIfAborted();
    const conversation = matchingConversationEndpoint(envelope.path, envelope.path);
    const failed = conversation
      ? originalJsonFailure(result) || !isRecord(result) || 'raw' in result || hasFailedStop(conversation.protocol, result)
      : isRecord(result) && result.error;
    if (failed) throw new AdminOperationError('UPSTREAM_FAILED', '代理请求失败');
    if (conversation && !finishedJsonConversation(conversation, result, envelope)) {
      if (envelope.stream) throw new AdminOperationError('UPSTREAM_FAILED', '流式响应已中断');
      return { status: 'incomplete', result };
    }
    return { status: isRecord(result) && result.status === 'incomplete' ? 'incomplete' : 'succeeded', result };
  } catch (error) {
    if (signal.aborted) throw new DOMException('已取消', 'AbortError');
    if (error instanceof AdminOperationError) throw error;
    if (error instanceof UpstreamProxyError && error.statusCode === 404) throw new AdminOperationError('NOT_FOUND', '下游密钥不存在');
    throw new AdminOperationError('UPSTREAM_FAILED', '代理请求失败');
  }
}

export async function runForegroundPlayground(input: unknown, signal: AbortSignal, write?: StreamWriter) {
  return executePlaygroundRequest(preparePlaygroundRequest(input), AbortSignal.any([signal, adminSessionSignal()]), write);
}
