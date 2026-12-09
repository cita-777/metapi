export function shouldIgnoreRowSelectionClick(target: EventTarget | null): boolean {
  const element = target as { closest?: (selector: string) => unknown } | null;
  return !!element?.closest?.('button, a, input, textarea, select, label, [role="button"]');
}

export function toggleSelectAllVisible(
  current: number[],
  visible: number[],
  checked: boolean,
  unique: (ids: number[]) => number[] = (ids) => Array.from(new Set(ids)),
): number[] {
  if (checked) return unique([...current, ...visible]);
  const removed = new Set(visible);
  return current.filter((id) => !removed.has(id));
}
