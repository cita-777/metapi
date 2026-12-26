import { isRecord } from '../../../shared/values.js';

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
