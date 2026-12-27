import { asRecord, asTrimmedString, isRecord } from '../../../shared/values.js';

const RESPONSES_TOOL_OUTPUT_TYPES = new Set([
  'function_call_output',
  'custom_tool_call_output',
]);

const RESPONSES_TERMINAL_STATUSES = new Set([
  'completed',
  'failed',
  'incomplete',
]);

// 直通事件可能只有增量，终帧不再带 output。只更新续接用的副本，完整快照优先。
export function collectResponsesHistoryItem(
  items: Map<number, Record<string, unknown>>,
  type: string,
  payload: Record<string, unknown>,
) {
  const snapshotEvent = type === 'response.output_item.added' || type === 'response.output_item.done';
  const summary = type === 'response.reasoning_summary_text.delta' || type === 'response.reasoning_summary_text.done';
  if (!snapshotEvent && !summary && type !== 'response.output_text.delta' && type !== 'response.output_text.done') return;
  const snapshot = snapshotEvent ? asRecord(payload.item) : null;
  const itemId = asTrimmedString(snapshot?.id ?? payload.item_id);
  const itemType = snapshot?.type ?? (summary ? 'reasoning' : 'message');
  let index = 0;
  if (typeof payload.output_index === 'number' && Number.isInteger(payload.output_index)) {
    index = payload.output_index;
    // 增量可能先按到达顺序占位。显式下标到达后随 ID 迁移，保留互换位置的另一项。
    const target = items.get(index);
    if (itemId && target?.id !== itemId) {
      for (const [key, item] of items) {
        if (item.id !== itemId || item.type !== itemType) continue;
        if (target) items.set(key, target);
        else items.delete(key);
        items.set(index, item);
        break;
      }
    }
  } else {
    // 缺少下标时优先按项目 ID 关联，思考和正文不能混用同一个位置。
    for (const [key, item] of items) {
      if (item.type === itemType && (!itemId || item.id === itemId)) {
        index = key;
        break;
      }
      index = Math.max(index, key + 1);
    }
  }
  const previous = items.get(index);
  const matches = previous && previous.type === itemType && (!previous.id || !itemId || previous.id === itemId);
  if (snapshotEvent) {
    if (!snapshot) return;
    const next = structuredClone(snapshot);
    if (matches) {
      const key = itemType === 'reasoning' ? 'summary' : 'content';
      const parts = next[key];
      if (Array.isArray(previous[key]) && (!Array.isArray(parts) || !parts.length)) next[key] = previous[key];
    }
    items.set(index, next);
    return;
  }
  const done = type.endsWith('.done');
  const text = done ? payload.text : payload.delta;
  if (typeof text !== 'string' || !text) return;
  if (previous && !matches) return;
  const item: Record<string, unknown> = previous ?? {
    type: itemType,
    ...(!summary && { role: 'assistant' }),
    ...(itemId && { id: itemId }),
  };
  const key = summary ? 'summary' : 'content';
  const existing = item[key];
  const parts: unknown[] = Array.isArray(existing) ? existing : [];
  const position = summary ? payload.summary_index : payload.content_index;
  const partIndex = typeof position === 'number' && Number.isInteger(position) && position >= 0 ? position : 0;
  // 不允许异常下标把下一轮请求扩展成稀疏大数组。
  if (partIndex > parts.length) return;
  const part: Record<string, unknown> = asRecord(parts[partIndex]) ?? { type: summary ? 'summary_text' : 'output_text' };
  part.text = done || typeof part.text !== 'string' ? text : part.text + text;
  parts[partIndex] = part;
  item[key] = parts;
  items.set(index, item);
}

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

  const type = asTrimmedString(payload.type).toLowerCase();
  if (
    type === 'response.completed'
    || type === 'response.failed'
    || type === 'response.incomplete'
  ) {
    if (isRecord(payload.response)) {
      const responseId = asTrimmedString(payload.response.id);
      return responseId || null;
    }
    return null;
  }

  const object = asTrimmedString(payload.object).toLowerCase();
  const status = asTrimmedString(payload.status).toLowerCase();
  if (
    (object === 'response' && RESPONSES_TERMINAL_STATUSES.has(status))
    || RESPONSES_TERMINAL_STATUSES.has(status)
  ) {
    const responseId = asTrimmedString(payload.id);
    return responseId || null;
  }

  if (isRecord(payload.response)) {
    const nestedStatus = asTrimmedString(payload.response.status).toLowerCase();
    if (RESPONSES_TERMINAL_STATUSES.has(nestedStatus)) {
      const responseId = asTrimmedString(payload.response.id);
      return responseId || null;
    }
  }

  return null;
}
