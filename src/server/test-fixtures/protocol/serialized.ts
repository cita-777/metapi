import { isRecord } from '../../shared/values.js';
import { readSseBlocks } from '../../transformers/shared/streamEvents.js';

export function protocolRecords(value: unknown): Record<string, unknown>[] {
  if (!Array.isArray(value) || !value.every(isRecord)) throw new TypeError('预期为协议对象数组');
  return value;
}

export function parseProtocolObject(data: string) {
  const payload: unknown = JSON.parse(data);
  if (!isRecord(payload)) throw new TypeError('事件数据应为 JSON 对象');
  return payload;
}

// 序列化器返回的是完整事件。截断、错误 JSON 和缺少数据都应使测试失败。
export function parseSseEvents(lines: string[]) {
  const events: Array<{ event: string | null; payload: Record<string, unknown> | '[DONE]' }> = [];
  const rest = readSseBlocks(lines.join(''), (_, event, data) => {
    if (!data) throw new Error('事件缺少 data');
    events.push({ event: event || null, payload: data === '[DONE]' ? data : parseProtocolObject(data) });
  });
  if (rest) throw new Error('事件未完整结束');
  return events;
}

export function parseSsePayloads(lines: string[]) {
  return parseSseEvents(lines).flatMap(({ payload }) => payload === '[DONE]' ? [] : [payload]);
}
