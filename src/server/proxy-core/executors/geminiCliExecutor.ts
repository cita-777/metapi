import { asTrimmedString } from '../../shared/values.js';
import type { RuntimeDispatchInput, RuntimeExecutor } from './types.js';
import {
  materializeErrorResponse,
  performFetch,
  withRequestBody,
} from './types.js';

function replaceGeminiCliModelInUserAgent(userAgent: string | undefined, modelName: string): string | undefined {
  const raw = userAgent?.trim();
  if (!raw) return undefined;
  return raw.replace(/^GeminiCLI\/([^/]+)\/[^ ]+ /i, `GeminiCLI/$1/${modelName} `);
}

function buildGeminiCliAttemptRequest(
  request: RuntimeDispatchInput['request'],
  modelName: string,
) {
  const body = structuredClone(request.body);
  const action = request.runtime?.action;
  if (action === 'countTokens') {
    delete body.model;
    delete body.project;
  } else {
    body.model = modelName;
  }
  const headers = { ...request.headers };
  const nextUserAgent = replaceGeminiCliModelInUserAgent(
    headers['User-Agent'] || headers['user-agent'],
    modelName,
  );
  if (nextUserAgent) {
    headers['User-Agent'] = nextUserAgent;
    delete headers['user-agent'];
  }
  return withRequestBody(request, body, headers);
}

export const geminiCliExecutor: RuntimeExecutor = {
  async dispatch(input: RuntimeDispatchInput) {
    const modelName = input.request.runtime?.modelName?.trim() || asTrimmedString(input.request.body.model) || 'unknown';
    const attemptRequest = buildGeminiCliAttemptRequest(input.request, modelName);
    const response = await performFetch(input, attemptRequest);
    return materializeErrorResponse(response);
  },
};
