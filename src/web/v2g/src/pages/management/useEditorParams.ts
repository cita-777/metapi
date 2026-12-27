import { useState } from 'react';
import { useDrawerAddress, type AddressPatch } from '@/components/shared/address';

/**
 * 编辑器开在地址里：带 createParam 时新建，editParams 里任意一个带着记录 ID 时编辑。
 * 刷新、分享和从别处跳来都能直接打开，按后退就是关闭。
 * alsoRemove 是跟着编辑器走的其他参数，关闭或换成另一个编辑器时一起移除。
 * target 为 undefined 时没有打开编辑器，为 null 时是新建。
 */
export function useEditorParams<T extends { id: number }>(
  rows: readonly T[] | undefined,
  editParams: readonly [string, ...string[]] = ['edit'],
  createParam = 'create',
  alsoRemove: readonly string[] = [],
) {
  const { params, isOpen, open, close } = useDrawerAddress([createParam, ...editParams, ...alsoRemove]);
  const creating = isOpen && params.has(createParam);
  const id = isOpen && !creating ? editParams.map((name) => params.get(name)).find((value) => value !== null) : undefined;
  // 打开时读到的内容留到关闭。列表刷新不会换掉正在编辑的版本，保存时才能发现别人改过。
  const [opened, setOpened] = useState<T>();
  const target = id === undefined ? undefined : String(opened?.id) === id ? opened : rows?.find((row) => String(row.id) === id);
  if (target !== opened) setOpened(target);
  return {
    params,
    target: creating ? null : target,
    /** 同一条记录有几层时，param 写明开到哪一层，例如连接的 models。 */
    open: (row: T, param: string = editParams[0]) => open({ [param]: row.id }),
    /** 新建。change 是跟着编辑器走的其他参数，也可以改 createParam 本身的值。 */
    create: (change: AddressPatch = {}) => open({ [createParam]: 1, ...change }),
    close,
  };
}
