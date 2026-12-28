import { Choice } from './ManagementUi';

/** 只控制列表快照的读取，不触发上游操作。 */
export function RefreshInterval({ seconds, onChange, options }: {
  seconds: number;
  onChange: (seconds: number) => void;
  options: number[];
}) {
  return (
    <Choice
      short
      label="自动刷新"
      value={String(seconds)}
      onChange={(value) => onChange(Number(value))}
      options={[
        { value: '0', label: '不自动刷新' },
        ...options.map((value) => ({ value: String(value), label: `每 ${value} 秒刷新` })),
      ]}
    />
  );
}
