import { asTrimmedString, isRecord } from '../../../shared/values.js';

export function geminiCliRequestedModel(body: unknown, countTokens: boolean): string {
  if (!isRecord(body)) return '';
  // Code Assist 计数只发 request.model。生成和已有的顶层模型仍使用原来的选路依据。
  if (!countTokens || body.model !== undefined) return asTrimmedString(body.model);
  const resource = isRecord(body.request) ? asTrimmedString(body.request.model) : '';
  return resource.startsWith('models/') ? resource.slice('models/'.length).trim() : '';
}

export function wrapGeminiCliRequest(input: {
  modelName: string;
  projectId: string;
  request: Record<string, unknown>;
}) {
  const { model: _model, ...requestPayload } = input.request;
  return {
    project: input.projectId,
    model: input.modelName,
    request: requestPayload,
  };
}

export function unwrapGeminiCliPayload<T>(payload: T): unknown {
  if (!isRecord(payload)) return payload;
  if (payload.response !== undefined) {
    return payload.response;
  }
  return payload;
}

// 兼容直接请求和客户端的 { model, project, request } 外层结构。
export function unwrapGeminiCliRequest(body: unknown): Record<string, unknown> {
  if (!isRecord(body)) return {};
  const { model: _model, ...request } = isRecord(body.request) ? body.request : body;
  return request;
}
