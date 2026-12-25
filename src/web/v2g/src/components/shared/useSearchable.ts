import { useRef } from 'react';

/** 不到这个数量时一眼就能看完，不显示搜索和筛选。 */
const SEARCHABLE_FROM = 6;

/** 是否显示筛选栏。切换条件时数据会先清空，期间沿用上一次的判断，筛选栏才不会闪一下。 */
export function useSearchable(total: number | undefined, filtered: boolean): boolean {
  const last = useRef(false);
  if (total !== undefined) last.current = filtered || total >= SEARCHABLE_FROM;
  return filtered || last.current;
}

