import { playgroundRequestSchema } from '../../shared/playgroundJobs.js';
import { getRuntimeResponseReader } from '../proxy-core/executors/types.js';
import { matchingConversationEndpoint } from '../proxy-core/originalContent.js';
import { originalJsonFailure } from '../proxy-core/originalResponse.js';
import { createOriginalStreamObserver } from '../proxy-core/originalStreamObserver.js';
import { cancelReaderOnAbort } from '../shared/async.js';
import { isNonEmptyString, isRecord, parseRecordOrEmpty } from '../shared/values.js';
import { hasBlockingFeedback } from '../transformers/shared/normalized.js';
import { adminSessionSignal } from './adminCredentialService.js';
import { AdminOperationError, parseAdminInput } from './adminOperationGuard.js';
import { normalizeProxyEnvelope, openTestProxyResponse, readTestProxyResponse, UpstreamProxyError, type ValidatedProxyTestEnvelope } from './proxyTestService.js';

export type PlaygroundOutcome = { status: 'succeeded' | 'incomplete'; result: unknown };
type StreamWriter = (bytes: Uint8Array, signal: AbortSignal) => void | Promise<void>;

// 下游断开时可能永远等不到下一次 drain。每次写完都移除监听，避免长流积累等待者。
async function writeChunk(write: StreamWriter, bytes: Uint8Array, signal: AbortSignal) {
  const pending = write(bytes, signal);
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

// 请求流式输出时，部分网关直接返回 JSON。此时仍需协议自身的结束证据。
function finishedJsonStream(protocol: string, value: unknown, envelope: ValidatedProxyTestEnvelope) {
  if (!isRecord(value)) return false;
  if (protocol === 'responses') return value.status === 'completed' || value.status === 'incomplete';
  if (protocol === 'messages') return !!value.stop_reason;
  if (protocol === 'gemini') {
    const { candidates = [] } = value;
    if (!Array.isArray(candidates)) return false;
    if (!candidates.length) return hasBlockingFeedback(value.promptFeedback);
    return candidates.every((candidate) => isRecord(candidate) && isNonEmptyString(candidate.finishReason));
  }
  return Array.isArray(value.choices) && value.choices.length >= expectedChoices(envelope)
    && value.choices.every((choice) => isRecord(choice) && !!choice.finish_reason);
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
    const observer = createOriginalStreamObserver(endpoint.protocol, array, (payload) => {
      if (endpoint.protocol === 'responses' && isRecord(payload) && payload.type === 'response.incomplete') incomplete = true;
    }, expectedChoices(envelope));
    // 前台流逐块传送并等待下游可写，临时作业才保留最终内容供按编号读取。
    const chunks: Uint8Array[] = [];
    let interrupted = false;
    while (true) {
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
      if (write) await writeChunk(write, part.value, signal);
      else chunks.push(part.value);
    }
    if (!observer.finish({ interrupted }).confirmed) throw new AdminOperationError('UPSTREAM_FAILED', '流式响应已中断');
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
      throw new AdminOperationError('UPSTREAM_FAILED', `上游请求失败（HTTP ${response.status}）`);
    }
    const type = response.headers.get('content-type')?.toLowerCase() ?? '';
    const array = envelope.path.includes(':streamGenerateContent') && type.includes('application/json');
    if (array || type.includes('text/event-stream')) return await readStream(envelope, response, signal, array, write);
    const result = await readTestProxyResponse(envelope, response, signal);
    signal.throwIfAborted();
    const conversation = matchingConversationEndpoint(envelope.path, envelope.path);
    if ((isRecord(result) && result.error) || (conversation && (originalJsonFailure(result) || (isRecord(result) && 'raw' in result)))) {
      throw new AdminOperationError('UPSTREAM_FAILED', '代理请求失败');
    }
    if (conversation && envelope.stream && !finishedJsonStream(conversation.protocol, result, envelope)) {
      throw new AdminOperationError('UPSTREAM_FAILED', '流式响应已中断');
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
