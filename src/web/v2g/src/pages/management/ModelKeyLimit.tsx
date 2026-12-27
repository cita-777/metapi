import { Field } from '@/components/shared/ManagementUi';
import { Input } from '@/components/ui/controls';

export function ModelKeyLimit({ value, onChange }: { value: string; onChange: (value: string) => void }) {
  return (
    <Field label="消费限额（USD）" hint="保存后会在你的 OpenRouter 账号中新建一个模型 Key">
      <Input type="number" step="any" min={0} placeholder="留空不限" value={value}
        onChange={(event) => onChange(event.target.value)} />
    </Field>
  );
}
