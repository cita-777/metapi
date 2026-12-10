export function pad2(value: number): string {
  return String(value).padStart(2, '0');
}

export function formatDateTimeInputValue(value: Date): string {
  const date = `${value.getFullYear()}-${pad2(value.getMonth() + 1)}-${pad2(value.getDate())}`;
  const time = `${pad2(value.getHours())}:${pad2(value.getMinutes())}`;
  return `${date}T${time}`;
}
