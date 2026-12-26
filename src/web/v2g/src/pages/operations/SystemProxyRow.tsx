import { useState } from 'react';
import { ErrorText } from '@/components/shared/ErrorText';
import { Button } from '@/components/ui/button';
import { toast } from '@/components/ui/toast';
import { formatDurationMs } from '../../../../domain/displayFormat';
import { isRecord } from '../../../../valueHelpers';
import type { SettingsField, SettingsForm } from './settingsForm';
import { FieldRow } from './SettingsRows';
import { api, useOperationsAction } from './useOperations';

/** 系统代理：直接测试输入框里的地址，不用先保存。 */
export function SystemProxyRow({ field, form }: { field: SettingsField; form: SettingsForm }) {
  const action = useOperationsAction();
  const url = String(form.draft[field.key] ?? '').trim();
  const [tested, setTested] = useState('');
  const test = async () => {
    setTested(url);
    const result = await action.run(
      (options) => api.testSystemProxy({ proxyUrl: url }, options),
      [],
      '',
    );
    if (!isRecord(result) || result.success !== true) return;
    toast.success(
      typeof result.latencyMs === 'number'
        ? `代理可以使用，用时 ${formatDurationMs(result.latencyMs)}`
        : '代理可以使用',
    );
  };
  return (
    <FieldRow
      field={field}
      form={form}
      hint={
        action.error && tested === url ? (
          <span role="alert" className="font-medium text-[var(--cb-down)]">
            <ErrorText error={action.error} expandable />
          </span>
        ) : undefined
      }
      action={
        <Button
          variant="secondary"
          className="h-11"
          disabled={!url || action.busy}
          onClick={() => void test()}
        >
          {action.busy ? '测试中…' : '测试'}
        </Button>
      }
    />
  );
}
