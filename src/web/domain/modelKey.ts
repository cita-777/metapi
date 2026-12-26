export { usesManagementKey } from '../../shared/siteConnectionModes.js';

/** 限额为美元，空白表示不限制。两套表单都不要经过面板的整数额度换算。 */
export function modelKeyCreation(limit: string, creationId: string) {
  if (!limit.trim()) return { creationId };
  const limitUsd = Number(limit);
  if (!Number.isFinite(limitUsd) || limitUsd <= 0) throw new Error('消费限额必须是正数（USD）');
  return { creationId, limitUsd };
}
