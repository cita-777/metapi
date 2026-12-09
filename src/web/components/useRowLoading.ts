import { useState } from 'react';

export function useRowLoading() {
  const [rowLoading, setRowLoading] = useState<Record<string, boolean>>({});

  async function withRowLoading(key: string | number, action: () => Promise<void>) {
    setRowLoading((current) => ({ ...current, [key]: true }));
    try {
      await action();
    } finally {
      setRowLoading((current) => ({ ...current, [key]: false }));
    }
  }

  return { rowLoading, withRowLoading };
}
