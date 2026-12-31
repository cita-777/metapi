import { asTrimmedString, isNonNullObject } from '../../shared/values.js';

export function stringifyToolInput(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  return isNonNullObject(value) ? JSON.stringify(value) : undefined;
}

export function stringifyToolArguments(value: unknown): string {
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return stringifyToolInput(value) ?? '';
}

export function responsesToolArguments(item: Record<string, unknown>, emitted = ''): string {
  const custom = asTrimmedString(item.type).toLowerCase() === 'custom_tool_call';
  const value = custom ? item.input : item.arguments;
  if (value != null) return stringifyToolArguments(value);

  // 兼容字段也可能只是占位值。已有增量时，只用包含完整前缀的快照补齐后缀。
  const fallback = stringifyToolArguments(custom ? item.arguments : item.input);
  return fallback.startsWith(emitted) ? fallback : '';
}
