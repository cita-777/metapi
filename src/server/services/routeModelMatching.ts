import { matchesTokenRouteModelPattern } from '../../shared/tokenRoutePatterns.js';
import { asTrimmedString, parseRecordOrEmpty } from '../shared/values.js';

export function normalizeModelAlias(modelName: string): string {
  const normalized = modelName.trim().toLowerCase();
  if (!normalized) return '';
  const slashIndex = normalized.lastIndexOf('/');
  if (slashIndex >= 0 && slashIndex < normalized.length - 1) {
    return normalized.slice(slashIndex + 1);
  }
  return normalized;
}

export function isRouteDisplayNameMatch(model: string, displayName: string | null | undefined): boolean {
  const alias = asTrimmedString(displayName);
  return !!alias && alias === model;
}

export function channelSupportsRequestedModel(channelSourceModel: string | null | undefined, requestedModel: string): boolean {
  const source = asTrimmedString(channelSourceModel);
  if (!source || source === requestedModel) return true;
  const alias = normalizeModelAlias(source);
  return (!!alias && alias === normalizeModelAlias(requestedModel)) || matchesTokenRouteModelPattern(requestedModel, source);
}

type ModelMapping = string | Record<string, unknown> | null;

export function resolveMappedModel(requestedModel: string, modelMapping?: ModelMapping): string {
  if (!modelMapping) return requestedModel;
  const entries = Object.entries(parseRecordOrEmpty(modelMapping));
  // 精确匹配优先。其余模式按配置顺序，空目标跳过。
  const exact = entries.find(([pattern]) => pattern === requestedModel);
  const target = asTrimmedString(exact?.[1]);
  if (target) return target;
  for (const [pattern, value] of entries) {
    const mapped = asTrimmedString(value);
    if (mapped && matchesTokenRouteModelPattern(requestedModel, pattern)) return mapped;
  }
  return requestedModel;
}

// 显示名聚合的通道可以对应不同模型。资格、熔断、计价和转发必须使用同一个实际模型。
export function resolveRouteModel(
  requestedModel: string,
  route: { displayName: string | null; modelMapping: ModelMapping },
) {
  const mappedModel = resolveMappedModel(requestedModel, route.modelMapping);
  const requestedByDisplayName = isRouteDisplayNameMatch(requestedModel, route.displayName);
  function sourceOrMappedModelFor({ channel }: { channel: { sourceModel: string | null } }) {
    return asTrimmedString(channel.sourceModel) || mappedModel;
  }
  const modelFor = requestedByDisplayName ? sourceOrMappedModelFor : () => mappedModel;
  return { mappedModel, requestedByDisplayName, modelFor, sourceOrMappedModelFor };
}
