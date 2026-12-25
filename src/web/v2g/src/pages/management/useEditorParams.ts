import { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';

/**
 * 从 URL 打开编辑器：带 createParam 时新建，editParams 里任意一个带着记录 ID 时编辑。
 * 关闭时移除这些参数，刷新页面不会再弹出，下次从别处跳来也能重新打开。
 * alsoRemove 是打开编辑器时附带的参数，关闭时一起移除。
 * target 为 undefined 时没有打开编辑器，为 null 时是新建。
 */
export function useEditorParams<T extends { id: number }>(
  rows: readonly T[] | undefined,
  editParams: readonly string[] = ['edit'],
  createParam = 'create',
  alsoRemove: readonly string[] = [],
) {
  const [params, setParams] = useSearchParams();
  const create = params.get(createParam);
  const id = editParams.map((name) => params.get(name)).find((value) => value !== null) ?? null;
  const request = create !== null ? `create:${create}` : id;
  const [target, setTarget] = useState<T | null | undefined>(create !== null ? null : undefined);
  const opened = useRef(create !== null ? request : null);

  useEffect(() => {
    if (!request) {
      // 用浏览器的后退离开这个地址时，跟着关掉由地址打开的编辑器。
      if (opened.current) setTarget(undefined);
      opened.current = null;
      return;
    }
    if (opened.current === request) return;
    const next = create !== null ? null : rows?.find((row) => String(row.id) === id);
    if (next === undefined) return;
    opened.current = request;
    setTarget(next);
  }, [request, create, id, rows]);

  const removeParams = (...names: string[]) => {
    setParams((previous) => {
      const next = new URLSearchParams(previous);
      for (const name of names) next.delete(name);
      return next;
    }, { replace: true });
  };
  const close = () => {
    setTarget(undefined);
    if (request) removeParams(createParam, ...editParams, ...alsoRemove);
  };
  return { params, removeParams, target, open: setTarget, close };
}
