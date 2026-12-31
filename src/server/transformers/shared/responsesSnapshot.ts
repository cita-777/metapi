import { isDeepStrictEqual } from 'node:util';
import { isRecord, parseJsonSafe } from '../../shared/values.js';
import { shouldKeepFunctionArguments } from './toolArguments.js';

// 只有完整前缀或等价的 JSON 对象能独立证明归属。后缀和占位只用于已有位置的补差。
export function matchResponsesSnapshot(
  existingText: string, incomingText: string, compareObjects: boolean, requireEvidence = false,
): string | undefined {
  if (requireEvidence && (!existingText.trim() || !incomingText.trim())) return;
  if (!incomingText) return '';
  if (!existingText) return incomingText;
  if (incomingText.startsWith(existingText)) {
    const suffix = incomingText.slice(existingText.length);
    if (compareObjects && suffix && !suffix.trim() && existingText.trimEnd().endsWith('}')) return '';
    return suffix;
  }
  if (!requireEvidence && existingText.endsWith(incomingText)) return '';

  // 函数参数快照可能重新序列化过。仅在文本匹配失败时比较对象，自定义工具仍按原文处理。
  if (compareObjects) {
    if (!requireEvidence && shouldKeepFunctionArguments(existingText, incomingText)) return '';
    const existing = parseJsonSafe(existingText);
    if (isRecord(existing) && isDeepStrictEqual(existing, parseJsonSafe(incomingText))) return '';
  }
}

export function computeNovelResponsesDelta(existingText: string, incomingText: string, compareObjects = false): string {
  const matched = matchResponsesSnapshot(existingText, incomingText, compareObjects);
  if (matched !== undefined) return matched;
  const maxOverlap = Math.min(existingText.length, incomingText.length);
  for (let overlap = maxOverlap; overlap > 0; overlap -= 1) {
    if (existingText.endsWith(incomingText.slice(0, overlap))) {
      return incomingText.slice(overlap);
    }
  }

  return incomingText;
}

export function extractResponsesOutputIndex(payload: Record<string, unknown>, fallback = 0): number {
  return (
    typeof payload.output_index === 'number' && Number.isFinite(payload.output_index)
      ? Math.max(0, Math.trunc(payload.output_index))
      : fallback
  );
}

export function allocateOutputId(used: Set<string>, fallback: string): string {
  let id = fallback;
  for (let suffix = 1; used.has(id); suffix++) id = `${fallback}_${suffix}`;
  used.add(id);
  return id;
}
