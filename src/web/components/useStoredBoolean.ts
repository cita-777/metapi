import { useEffect, useState } from 'react';

export function useStoredBoolean(storageKey: string) {
  const [value, setValue] = useState(() => {
    try {
      return typeof localStorage !== 'undefined' && localStorage.getItem(storageKey) === 'true';
    } catch {
      return false;
    }
  });

  useEffect(() => {
    try {
      if (typeof localStorage !== 'undefined') localStorage.setItem(storageKey, String(value));
    } catch {
      // 浏览器禁用存储时，仍允许在当前页面使用筛选。
    }
  }, [storageKey, value]);

  return [value, setValue] as const;
}
