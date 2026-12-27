import { useCallback, useEffect, useRef } from 'react';
import { createUuid } from '../browser.js';
import { modelKeyRebuildWarning } from '../../shared/siteConnectionModes.js';
import { commandWarnings } from './commandResult.js';

export { usesManagementKey } from '../../shared/siteConnectionModes.js';

/** 仅在已保存模型 Key 并要求发现模型的操作中调用。后台初始化还会单独返回各步骤状态。 */
export function modelKeyRefreshWarning(result: Record<string, unknown>): string | null {
  const warnings = commandWarnings(result, { excludeBalance: true });
  if (warnings.includes(modelKeyRebuildWarning)) return modelKeyRebuildWarning;
  if (warnings.length || result.refreshedModels === false || result.rebuiltRoutes === false) {
    return '模型 Key 已保存，模型或路由刷新未完成，请单独刷新模型';
  }
  return null;
}

type CreationTarget = { creationId: string; expectedIdentityRevision?: number };

/** 同一表单记住首次选中每个目标时的代次和创建 ID。切换填写方式或刷新列表都不能重置。 */
export function useModelKeyCreation(
  targetId: number,
  { open = true, expectedIdentityRevision }: { open?: boolean; expectedIdentityRevision?: number } = {},
) {
  const targets = useRef(new Map<number, CreationTarget>());
  const operation = useCallback(() => {
    const existing = targets.current.get(targetId);
    if (existing) return existing;
    const target = { creationId: createUuid(), expectedIdentityRevision };
    targets.current.set(targetId, target);
    return target;
  }, [targetId, expectedIdentityRevision]);

  useEffect(() => {
    if (!open) targets.current.clear();
    else if (targetId) operation();
  }, [open, targetId, operation]);

  return (limit: string, mode: 'create' | 'paste' = 'create') => {
    const target = operation();
    if (mode === 'paste') return { expectedIdentityRevision: target.expectedIdentityRevision };
    if (!limit.trim()) return target;
    const limitUsd = Number(limit);
    if (!Number.isFinite(limitUsd) || limitUsd <= 0) throw new Error('消费限额必须是正数（USD）');
    return { ...target, limitUsd };
  };
}
