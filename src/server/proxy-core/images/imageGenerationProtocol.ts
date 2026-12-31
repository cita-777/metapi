import { isNonEmptyString, isRecord } from '../../shared/values.js';

type ImageResult<T> = { ok: true; value: T } | { ok: false; message: string };

type ImageRequest = {
  body: Record<string, unknown>;
  requestedModel: string;
};

/**
 * 校验并规范化图像生成请求，避免把明显无效的请求发送到上游。
 * 图像模型的可选参数由上游决定，这里只约束 OpenAI Images API 的必填字段。
 */
export function normalizeImageGenerationRequest(body: unknown): ImageResult<ImageRequest> {
  if (!isRecord(body)) {
    return { ok: false, message: 'request body must be a JSON object' };
  }

  const rawModel = body.model;
  if (rawModel !== undefined && typeof rawModel !== 'string') {
    return { ok: false, message: 'model must be a string' };
  }

  const prompt = body.prompt;
  if (!isNonEmptyString(prompt)) {
    return { ok: false, message: 'prompt is required' };
  }

  const requestedModel = (rawModel === undefined ? 'gpt-image-1' : rawModel).trim();
  if (!requestedModel) {
    return { ok: false, message: 'model must not be empty' };
  }

  return {
    ok: true,
    value: {
      body: {
        ...body,
        model: requestedModel,
        prompt: prompt.trim(),
      },
      requestedModel,
    },
  };
}

// 异常正文可能带有请求凭据，只返回本地说明。
export function parseUpstreamImageResponse(text: string): ImageResult<Record<string, unknown>> {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { ok: false, message: 'Upstream returned malformed JSON' };
  }
  if (!isRecord(value)) {
    return { ok: false, message: 'Upstream returned an invalid image response' };
  }
  if (!Array.isArray(value.data) || value.data.length === 0) {
    return { ok: false, message: 'Upstream image response did not include data' };
  }
  const hasImage = value.data.some((item: unknown) =>
    isRecord(item) && (isNonEmptyString(item.url) || isNonEmptyString(item.b64_json)));
  if (!hasImage) {
    return { ok: false, message: 'Upstream image response did not include an image' };
  }
  return { ok: true, value };
}
