import type { LampItem } from '@/components/shared/Lamps';
import type { ModelConnection } from './useModelsResources';

/** 这个连接现在能不能提供这个模型。 */
export function accessLamp(connection: ModelConnection): Pick<LampItem, 'state' | 'status'> {
  if (connection.status === 'expired') return { state: 'error', status: '凭据已失效' };
  if (connection.status !== 'active') return { state: 'off', status: '已停用' };
  if (connection.available) return { state: 'on', status: '可用' };
  return { state: 'warn', status: connection.siteOff ? '站点已停用' : '暂时不可用' };
}

const ORDER = { on: 0, warn: 1, error: 2, off: 3 } as const;

/** 能用的连接排在前面。 */
export function compareAccess(left: ModelConnection, right: ModelConnection): number {
  return ORDER[accessLamp(left).state] - ORDER[accessLamp(right).state];
}

/** 提供这个模型的连接，一个连接一盏灯。 */
export function accessLamps(connections: readonly ModelConnection[]) {
  return [...connections].sort(compareAccess).map((connection) => ({
    id: connection.id,
    name: connection.site === connection.name ? connection.name : `${connection.name}，${connection.site}`,
    ...accessLamp(connection),
  }));
}

const ENDPOINT_LABELS: Record<string, string> = {
  openai: 'Chat Completions',
  'openai-response': 'Responses',
  'openai-response-compact': 'Responses Compact',
  anthropic: 'Messages',
  gemini: 'Gemini',
  embeddings: 'Embeddings',
  'jina-rerank': 'Rerank',
  'image-generation': 'Images',
  'openai-video': 'Video',
};

/** 上游标注的接口类型。没有收录的原样显示。 */
export function endpointLabel(type: string): string {
  return Object.hasOwn(ENDPOINT_LABELS, type) ? ENDPOINT_LABELS[type]! : type;
}

/** 模型名里的厂商前缀和名称本身，前缀显示得淡一些。 */
export function splitModelName(name: string): [prefix: string, rest: string] {
  const slash = name.lastIndexOf('/');
  return slash < 0 || slash === name.length - 1 ? ['', name] : [name.slice(0, slash + 1), name.slice(slash + 1)];
}
