export function asTrimmedString(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}
