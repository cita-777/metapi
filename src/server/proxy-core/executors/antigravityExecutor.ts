import assert from 'node:assert/strict';
import { asTrimmedString, isRecord } from '../../shared/values.js';
import { createHash, randomUUID } from 'node:crypto';
import { Headers, Response } from 'undici';
import { captureGeminiUsage, captureProxyUsage } from '../../services/proxyUsageParser.js';
import { geminiGenerateContentTransformer } from '../../transformers/gemini/generate-content/index.js';
import { wrapGeminiCliRequest } from '../../transformers/gemini/generate-content/cliBridge.js';
import { throwIfRequestTerminated } from '../logicalRequestLifecycle.js';
import type { RuntimeDispatchInput, RuntimeExecutor, RuntimeResponse } from './types.js';
import {
  getRuntimeResponseReader,
  materializeErrorResponse,
  performFetch,
  readRuntimeResponseText,
  withRequestBody,
} from './types.js';

const ANTIGRAVITY_RUNTIME_BASE_URLS = [
  'https://daily-cloudcode-pa.googleapis.com',
  'https://daily-cloudcode-pa.sandbox.googleapis.com',
] as const;

function antigravityRequestType(modelName: string): 'image_gen' | 'agent' {
  return modelName.includes('image') ? 'image_gen' : 'agent';
}

function generateAntigravityProjectId(): string {
  const adjectives = ['useful', 'bright', 'swift', 'calm', 'bold'];
  const nouns = ['signal', 'river', 'rocket', 'forest', 'bridge'];
  const adjective = adjectives[Math.floor(Math.random() * adjectives.length)];
  const noun = nouns[Math.floor(Math.random() * nouns.length)];
  const suffix = Math.floor(100000 + Math.random() * 900000);
  return `${adjective}-${noun}-${suffix}`;
}

function extractFirstUserText(value: unknown): string {
  if (!Array.isArray(value)) return '';
  for (const content of value) {
    if (!content || typeof content !== 'object' || Array.isArray(content)) continue;
    const record = content as Record<string, unknown>;
    if (asTrimmedString(record.role) !== 'user') continue;
    const parts = Array.isArray(record.parts) ? record.parts : [];
    for (const part of parts) {
      if (!part || typeof part !== 'object' || Array.isArray(part)) continue;
      const text = asTrimmedString((part as Record<string, unknown>).text);
      if (text) return text;
    }
  }
  return '';
}

function generateStableAntigravitySessionId(payload: Record<string, unknown>): string {
  const firstUserText = extractFirstUserText(
    payload.request && typeof payload.request === 'object' && !Array.isArray(payload.request)
      ? (payload.request as Record<string, unknown>).contents
      : undefined,
  );
  if (!firstUserText) {
    return `-${BigInt(`0x${randomUUID().replace(/-/g, '').slice(0, 16)}`).toString()}`;
  }
  const digest = createHash('sha256').update(firstUserText).digest('hex').slice(0, 16);
  const bigint = BigInt(`0x${digest}`) & BigInt('0x7fffffffffffffff');
  return `-${bigint.toString()}`;
}

function adaptAntigravityGenerationRequest(request: Record<string, unknown>, modelName: string): void {
  const { fieldName, snakeName } = geminiGenerateContentTransformer.inbound;
  // 只转换函数声明的协议字段，schema、调用参数和工具结果可能包含同名用户键。
  for (const tool of Array.isArray(request.tools) ? request.tools : []) {
    if (!isRecord(tool)) continue;
    const declarations = tool[fieldName(tool, 'functionDeclarations')];
    if (!Array.isArray(declarations)) continue;
    for (const [index, declaration] of declarations.entries()) {
      if (!isRecord(declaration)) continue;
      const schemaKey = fieldName(declaration, 'parametersJsonSchema');
      if (declaration[schemaKey] === undefined) continue;
      // 同时提供 parameters 时，沿用改名后同名字段由后者覆盖的顺序。
      declarations[index] = Object.fromEntries(Object.entries(declaration).map(([key, value]) =>
        [key === schemaKey ? 'parameters' : key, value]));
    }
  }
  delete request[fieldName(request, 'safetySettings')];
  if (modelName.includes('claude')) {
    const configKey = fieldName(request, 'toolConfig');
    const config = request[configKey];
    const toolConfig = isRecord(config) ? config : {};
    // 新写入的字段跟随工具配置的写法，原有的另一种写法不能同时发出。
    const callingKey = configKey === 'toolConfig' ? 'functionCallingConfig' : snakeName('functionCallingConfig');
    delete toolConfig[fieldName(toolConfig, 'functionCallingConfig')];
    toolConfig[callingKey] = { mode: 'VALIDATED' };
    request[configKey] = toolConfig;
  } else {
    const config = request[fieldName(request, 'generationConfig')];
    if (isRecord(config)) delete config[fieldName(config, 'maxOutputTokens')];
  }
}

function buildAntigravityRuntimeBody(input: RuntimeDispatchInput['request'], fromOriginal: boolean) {
  if (input.runtime?.action === 'countTokens') return input.body;
  const modelName = input.runtime?.modelName?.trim() || asTrimmedString(input.body.model);
  const payload: Record<string, unknown> = fromOriginal
    ? wrapGeminiCliRequest({
      modelName, projectId: input.runtime?.oauthProjectId || '',
      request: geminiGenerateContentTransformer.inbound.normalizeRequest(input.body.request, modelName, 'gemini'),
    })
    : structuredClone(input.body);
  const requestType = antigravityRequestType(modelName);
  const projectId = asTrimmedString(payload.project) || generateAntigravityProjectId();

  payload.model = modelName;
  payload.project = projectId;
  payload.userAgent = 'antigravity';
  payload.requestType = requestType;
  payload.requestId = requestType === 'image_gen'
    ? `image_gen/${Date.now()}/${randomUUID()}/12`
    : `agent-${randomUUID()}`;

  const request = payload.request;
  if (isRecord(request)) {
    adaptAntigravityGenerationRequest(request, modelName);
    if (requestType !== 'image_gen') {
      request.sessionId = generateStableAntigravitySessionId(payload);
    }
  }

  return payload;
}

function antigravityShouldRetryNoCapacity(
  status: number,
  responseText: string,
): boolean {
  return status === 503 && responseText.toLowerCase().includes('no capacity available');
}

// 只有明确拒绝的容量错误可以换地址。已经生成、报告用量或不完整的响应交回入口结算。
function canRetryCapacity(text: string): boolean {
  const raw = text.trimStart();
  if (!raw.startsWith('{')) return !raw.startsWith('[') && !/^(?:event|data):/m.test(raw);
  try {
    const payload: unknown = JSON.parse(raw);
    return isRecord(payload) && payload.response == null && payload.candidates == null
      && payload.promptFeedback == null && payload.prompt_feedback == null
      && !captureProxyUsage(payload).upstreamUsagePresent;
  } catch {
    return false;
  }
}

function antigravityNoCapacityRetryDelay(attempt: number): number {
  return Math.min((attempt + 1) * 250, 2000);
}

function antigravityUsesStreamEndpoint(request: RuntimeDispatchInput['request']): boolean {
  return request.runtime?.action === 'streamGenerateContent'
    || request.path.includes(':streamGenerateContent');
}

function antigravityShouldAggregateStreamResponse(request: RuntimeDispatchInput['request']): boolean {
  return antigravityUsesStreamEndpoint(request) && request.runtime?.stream !== true;
}

async function materializeAntigravitySuccessResponse(
  response: RuntimeResponse,
  { request, signal }: RuntimeDispatchInput,
): Promise<RuntimeResponse> {
  if (!antigravityShouldAggregateStreamResponse(request)) return response;
  // Gemini 入口在首字节观测之后自行聚合，读取中断时也能保留已收到的用量。
  if (request.runtime?.geminiEnvelope === 'gemini-cli') return response;

  const contentType = response.headers.get('content-type');
  const headers = new Headers(response.headers);
  headers.set('content-type', 'application/json; charset=utf-8');
  headers.delete('content-encoding');
  headers.delete('content-length');

  const stream = geminiGenerateContentTransformer.stream;
  const state = stream.createStreamState();
  const envelope = { upstream: true, downstream: false };
  const incomplete = () => {
    // 客户端取消和请求总超时由逻辑请求处理，其他读取中断与站点地址无关。
    throwIfRequestTerminated();
    const body = { error: { code: 502, message: 'Incomplete Gemini upstream stream' } };
    const error: RuntimeResponse = new Response(JSON.stringify(body), { status: 502, headers });
    error.aggregateFailure = {
      ...captureGeminiUsage(state.usage),
      upstreamHeaders: response.headers, upstreamPath: request.path,
    };
    return error;
  };

  let payload: unknown;
  if (stream.isSseContentType(contentType)) {
    // 按帧保留用量，避免传输中断时整包读取丢掉已收到的事件。
    const aggregate = stream.createAggregateState();
    try {
      await stream.readUpstreamSse({ reader: getRuntimeResponseReader(response), state, envelope, aggregate });
    } catch {
      return incomplete();
    }
    if (stream.getStreamFailure(state)) return incomplete();
    payload = stream.serializeAggregateForDownstream(aggregate, false);
  } else {
    const raw = await readRuntimeResponseText(response, { strict: true }).catch(() => null);
    if (raw === null) return incomplete();
    const result = stream.resolveUpstreamBody({ raw, contentType, aggregate: true, state, envelope });
    if (result.failure) return incomplete();
    payload = result.payload;
  }
  // 中止与完整尾帧同时到达时，仍把用量交给超时失败路径结算。
  if (signal?.aborted) return incomplete();
  return new Response(JSON.stringify(payload), { status: response.status, headers });
}

async function waitMs(ms: number): Promise<void> {
  if (ms <= 0) return;
  await new Promise((resolve) => setTimeout(resolve, ms));
}

export const antigravityExecutor: RuntimeExecutor = {
  async dispatch(input: RuntimeDispatchInput) {
    const original = input.request.requestBody === 'original' && input.request.runtime?.geminiEnvelope === 'gemini-cli';
    let runtimeBody: Record<string, unknown> | undefined;
    const baseAttempts = 3;
    const useStreamEndpoint = antigravityUsesStreamEndpoint(input.request);
    let lastResponse: RuntimeResponse | null = null;
    let retryReason = input.request.retryReason;

    attemptLoop:
    for (let attempt = 0; attempt < baseAttempts; attempt += 1) {
      for (const baseUrl of ANTIGRAVITY_RUNTIME_BASE_URLS) {
        const requestUrl = `${baseUrl}${input.request.path}`;
        // 原文字节和压缩头只属于第一次发送。切换地址时重新构建，不复用已消耗的原文。
        const outgoing = original && !retryReason ? input.request : withRequestBody(
          { ...input.request, retryReason, requestBody: original ? 'retry' : input.request.requestBody },
          runtimeBody ??= buildAntigravityRuntimeBody(input.request, original),
          {
            Authorization: input.request.headers.Authorization || input.request.headers.authorization || '',
            'Content-Type': 'application/json',
            Accept: useStreamEndpoint ? 'text/event-stream' : 'application/json',
            'User-Agent': 'antigravity/1.19.6 darwin/arm64',
          },
        );
        let response: RuntimeResponse;
        try {
          response = await performFetch(input, outgoing, requestUrl);
        } catch (error) {
          if (input.singleAttempt) throw error;
          retryReason = 'address';
          if (baseUrl !== ANTIGRAVITY_RUNTIME_BASE_URLS[ANTIGRAVITY_RUNTIME_BASE_URLS.length - 1]) {
            continue;
          }
          if (attempt + 1 < baseAttempts) {
            continue attemptLoop;
          }
          throw error;
        }
        if (response.ok) {
          return materializeAntigravitySuccessResponse(response, input);
        }

        if (input.singleAttempt || (response.status !== 429 && response.status !== 503)
          || geminiGenerateContentTransformer.stream.isSseContentType(response.headers.get('content-type'))) {
          return response;
        }
        const error = await materializeErrorResponse(response);
        lastResponse = error.response;
        if (error.text === null || !canRetryCapacity(error.text)) return lastResponse;

        if (response.status === 429) {
          retryReason = 'capacity';
          continue;
        }

        if (antigravityShouldRetryNoCapacity(response.status, error.text)) {
          retryReason = 'capacity';
          if (baseUrl !== ANTIGRAVITY_RUNTIME_BASE_URLS[ANTIGRAVITY_RUNTIME_BASE_URLS.length - 1]) {
            continue;
          }
          if (attempt + 1 < baseAttempts) {
            await waitMs(antigravityNoCapacityRetryDelay(attempt));
            continue attemptLoop;
          }
        }

        return lastResponse;
      }
    }

    assert(lastResponse);
    return lastResponse;
  },
};
