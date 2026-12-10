import { formatMessage } from '../i18n';
import { formatInteger } from './displayFormat';

const entityLabels = {
  account: ['1 个账号', '{count} 个账号'],
  connection: ['1 条连接', '{count} 条连接'],
  site: ['1 个站点', '{count} 个站点'],
  model: ['1 个模型', '{count} 个模型'],
  channel: ['1 通道', '{count} 通道'],
  item: ['1 项', '{count} 项'],
} as const;

// 先选整句的单复数形式，再插入分组后的整数，避免逐节点翻译丢失数量上下文。
export function formatEntityCount(count: number, entity: keyof typeof entityLabels, translate: (text: string) => string): string {
  return formatMessage(entityLabels[entity][count === 1 ? 0 : 1], { count: formatInteger(count) }, translate);
}
