import { isRecord } from '../../../shared/values.js';
import { isEmptyArgumentsObject, shouldKeepFunctionArguments, stringifyToolInput } from '../../shared/toolArguments.js';

// 记号只保留在本轮收集的副本里，不进入协议字段。
export const textDoneMarker = Symbol('responses.text.done');
export const partDoneMarker = Symbol('responses.part.done');
const emptyArgumentsPlaceholder = Symbol('responses.function_call.empty_arguments');
type OutputItem = Record<string, unknown> & {
  [textDoneMarker]?: true;
  [partDoneMarker]?: true;
  [emptyArgumentsPlaceholder]?: true;
};

function carryPartMarkers(before: OutputItem, part: OutputItem) {
  if (before[textDoneMarker]) part[textDoneMarker] = true;
  if (before[partDoneMarker]) part[partDoneMarker] = true;
}

export function preservePartText(previous: unknown, incoming: OutputItem) {
  if (!isRecord(previous) || previous.type !== incoming.type) return;
  const field = incoming.type === 'refusal' ? 'refusal' : 'text';
  if (!incoming[field] && previous[field]) incoming[field] = previous[field];
}

function mergeParts(previous: unknown[], snapshot: unknown) {
  if (!Array.isArray(snapshot) || !snapshot.length) return previous;
  for (const [index, before] of previous.entries()) {
    const part = snapshot[index];
    if (!part) snapshot[index] = before;
    else if (isRecord(before) && isRecord(part)) {
      preservePartText(before, part);
      carryPartMarkers(before, part);
    }
  }
  return snapshot;
}

export function fillOutputSnapshot(current: OutputItem, snapshot: OutputItem) {
  // 新快照可以只列出部分段落。保留缺省的文本和已经发过的结束标记。
  if (Array.isArray(current.content)) {
    snapshot.content = mergeParts(current.content, snapshot.content);
  }
  if (Array.isArray(current.summary)) {
    snapshot.summary = mergeParts(current.summary, snapshot.summary);
  }
  if (current.type === 'custom_tool_call' && (snapshot.input == null || snapshot.input === '') && current.input) {
    snapshot.input = current.input;
  }
  if (current.type === 'function_call' && (
    shouldKeepFunctionArguments(current.arguments, snapshot.arguments)
    || (current[emptyArgumentsPlaceholder] && isEmptyArgumentsObject(snapshot.arguments))
  )) {
    snapshot.arguments = current.arguments;
  }
  if (
    Array.isArray(current.partial_images)
    && (!Array.isArray(snapshot.partial_images) || snapshot.partial_images.length <= 0)
  ) {
    snapshot.partial_images = current.partial_images;
  }
}

export function beginToolInput(item: OutputItem) {
  if (item.type === 'function_call' && isEmptyArgumentsObject(item.arguments)) {
    // 声明中的空对象可能只是占位。等参数完成才能确认它是不是最终值。
    item[emptyArgumentsPlaceholder] = true;
    item.arguments = '';
  }
}

export function finishFunctionArguments(item: OutputItem) {
  if (!item[emptyArgumentsPlaceholder]) return;
  if (!stringifyToolInput(item.arguments)?.trim()) item.arguments = '{}';
  delete item[emptyArgumentsPlaceholder];
}

export function applyToolInput(item: OutputItem, payload: Record<string, unknown>, done: boolean) {
  const custom = item.type === 'custom_tool_call';
  const field = custom ? 'input' : 'arguments';
  if (!done) {
    if (typeof payload.delta === 'string' && payload.delta) {
      item[field] = (stringifyToolInput(item[field]) ?? '') + payload.delta;
      if (!custom && payload.delta.trim()) delete item[emptyArgumentsPlaceholder];
    }
    return;
  }

  const value = stringifyToolInput(payload[field]) ?? '';
  if (custom) {
    // 自定义输入是原文，空格和 {} 都是有效内容。省略输入时沿用已经发出的片段。
    item.input = value || item.input;
  } else {
    if (!shouldKeepFunctionArguments(item.arguments, value)) item.arguments = value;
    finishFunctionArguments(item);
  }
}
