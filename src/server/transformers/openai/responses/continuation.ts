import { asRecord, asTrimmedString, isRecord } from '../../../shared/values.js';
import { classifyResponsesStreamEvent } from '../../shared/protocolLifecycle.js';

const RESPONSES_TOOL_OUTPUT_TYPES = new Set([
  'function_call_output',
  'custom_tool_call_output',
]);

function collectResponsesErrorFragments(value: unknown): string[] {
  if (!value) return [];
  if (typeof value === 'string') return [value];
  if (!isRecord(value)) return [];

  const fragments = [
    value.type,
    value.code,
    value.message,
    value.reason,
  ]
    .map((entry) => asTrimmedString(entry))
    .filter(Boolean);

  if (isRecord(value.error)) {
    fragments.push(...collectResponsesErrorFragments(value.error));
  }

  if (isRecord(value.response)) {
    fragments.push(...collectResponsesErrorFragments(value.response));
  }

  if (isRecord(value.incomplete_details)) {
    fragments.push(...collectResponsesErrorFragments(value.incomplete_details));
  }

  return fragments;
}

function hasResponsesToolOutput(input: unknown): boolean {
  if (!Array.isArray(input)) return false;
  return input.some((item) => {
    if (!isRecord(item)) return false;
    const type = asTrimmedString(item.type).toLowerCase();
    if (!RESPONSES_TOOL_OUTPUT_TYPES.has(type)) return false;
    return asTrimmedString(item.call_id ?? item.id).length > 0;
  });
}

export function shouldInferResponsesPreviousResponseId(
  body: Record<string, unknown> | null | undefined,
  candidatePreviousResponseId: unknown,
): candidatePreviousResponseId is string {
  if (!body) return false;
  if (asTrimmedString(body.previous_response_id)) return false;
  const candidate = asTrimmedString(candidatePreviousResponseId);
  if (!candidate) return false;
  return hasResponsesToolOutput(body.input);
}

export function withResponsesPreviousResponseId(
  body: Record<string, unknown>,
  previousResponseId: string,
): Record<string, unknown> {
  return {
    ...body,
    previous_response_id: previousResponseId.trim(),
  };
}

export function stripResponsesPreviousResponseId(
  body: Record<string, unknown>,
): { body: Record<string, unknown>; removed: boolean } {
  if (!Object.prototype.hasOwnProperty.call(body, 'previous_response_id')) {
    return { body, removed: false };
  }
  const next = { ...body };
  delete next.previous_response_id;
  return { body: next, removed: true };
}

export function isResponsesPreviousResponseNotFoundError(input: {
  rawErrText?: string | null;
  payload?: unknown;
}): boolean {
  const fragments = [
    ...collectResponsesErrorFragments(input.payload),
  ];
  const rawErrText = asTrimmedString(input.rawErrText);
  if (rawErrText) fragments.push(rawErrText);
  const combined = fragments.join(' ').toLowerCase();
  if (!combined) return false;
  return (
    combined.includes('previous_response_not_found')
    || /previous[\s_-]*response(?:[\s_-]*(?:id|identifier))?[\s_-]*not[\s_-]*found/i.test(combined)
  );
}

export function extractResponsesTerminalResponseId(payload: unknown): string | null {
  if (!isRecord(payload)) return null;

  const response = asRecord(payload.response);
  const status = asTrimmedString(payload.status).toLowerCase();
  const nestedStatus = asTrimmedString(response?.status).toLowerCase();
  // 流式观察可能先于结束判定。失败帧不能覆盖同一会话下其他请求的续接 ID。
  const terminal = classifyResponsesStreamEvent(null, payload);
  if (terminal.isFailureEvent || response?.error || status === 'failed' || nestedStatus === 'failed') return null;

  if (terminal.isCompletedEvent || terminal.isIncompleteEvent) return asTrimmedString(response?.id) || null;
  if (status === 'completed' || status === 'incomplete') return asTrimmedString(payload.id) || null;
  if (nestedStatus === 'completed' || nestedStatus === 'incomplete') return asTrimmedString(response?.id) || null;
  return null;
}
