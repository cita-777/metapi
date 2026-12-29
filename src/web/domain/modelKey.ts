import { useCallback, useEffect, useRef } from 'react';
import { createUuid } from '../browser.js';

export { usesManagementKey } from '../../shared/siteConnectionModes.js';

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
