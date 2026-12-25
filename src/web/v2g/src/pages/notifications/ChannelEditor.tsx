import { useId, useMemo, useState } from 'react';
import { ConfirmButton, Editor, Field, FormSection, Toggle } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { toast } from '@/components/ui/toast';
import { cn } from '@/lib/utils';
import { isRecord } from '../../../../valueHelpers';
import { notificationResultSchema } from '../../../../domain/operationsContracts';
import { SettingControl } from '../operations/SettingsRows';
import {
  useSettingsForm,
  type SettingsField,
  type SettingsForm,
} from '../operations/settingsForm';
import { api, useOperationsAction, type useRuntimeSettings } from '../operations/useOperations';
import type { NotificationChannel } from './channels';

export function ChannelEditor({
  channel,
  resource,
  onClose,
}: {
  channel: NotificationChannel;
  resource: ReturnType<typeof useRuntimeSettings>;
  onClose: () => void;
}) {
  const fields = useMemo(() => [...channel.fields, ...(channel.more ?? [])], [channel]);
  const form = useSettingsForm(resource, fields);
  const action = useOperationsAction();
  const removal = useOperationsAction();
  const [failure, setFailure] = useState('');
  const { settings } = form;
  if (!settings) return null;
  // 第一次填完就直接启用；以后特意关掉的渠道，改内容时不会自动打开。
  const first = !channel.target(settings);
  const save = () => form.save(first ? { [channel.enabled]: true } : undefined);
  const test = async () => {
    setFailure('');
    if (!(await save())) return;
    const result = notificationResultSchema.safeParse(
      await action.run((options) => api.testNotification(channel.id, options), [], ''),
    );
    if (!result.success) return;
    if (result.data.success) toast.success('已发送，请查收');
    // 服务器的原因以渠道名开头，抽屉标题已经写了。
    else setFailure((result.data.channels[0]?.error ?? '').replace(`${channel.id}: `, ''));
  };
  const remove = async () => {
    const result = await removal.run(
      (options) => api.updateOperationsSettings(channel.forget, options),
      ['settings'],
      `已移除 ${channel.title}`,
    );
    if (isRecord(result) && result.success === true) onClose();
  };
  const error = failure || action.error;
  const busy = form.busy || action.busy || removal.busy;
  const field = (item: SettingsField) => <ChannelField key={item.key} field={item} form={form} />;
  return (
    <Editor
      title={channel.title}
      avatar={<channel.icon className="size-7" strokeWidth={1.75} />}
      // 保存并测试后抽屉还开着，这时没有未保存的内容，关闭时不用再问。
      draft={form.changed.map((item) => item.key)}
      saveLabel="保存"
      saving={busy}
      error={form.error || removal.error || (error && `没有发送成功：${error}`)}
      footerStart={
        <div className="flex items-center gap-1">
          {(first || settings[channel.enabled]) && (
            <Button variant="secondary" disabled={busy} onClick={() => void test()}>
              发送测试
            </Button>
          )}
          {!first && (
            <ConfirmButton
              variant="ghost"
              disabled={busy}
              title={`移除 ${channel.title}？`}
              description="已填的内容会清空，以后不再发到这里。"
              confirmLabel="移除"
              onConfirm={() => void remove()}
            >
              移除
            </ConfirmButton>
          )}
        </div>
      }
      onClose={onClose}
      onSave={() =>
        void save().then((saved) => {
          if (saved) onClose();
        })
      }
    >
      <div className={cn('grid gap-5', channel.fields.length > 3 && 'sm:grid-cols-2')}>
        {channel.fields.map(field)}
      </div>
      {channel.more && (
        <FormSection title="高级设置">{channel.more.map(field)}</FormSection>
      )}
    </Editor>
  );
}

function ChannelField({ field, form }: { field: SettingsField; form: SettingsForm }) {
  const id = useId();
  const error = form.errorOf(field.key);
  if (field.kind === 'boolean')
    return (
      <div className="sm:col-span-full">
        <Toggle
          label={field.label}
          hint={field.hint}
          checked={form.draft[field.key] === true}
          onChange={(value) => form.set(field.key, value)}
        />
      </div>
    );
  return (
    <div onBlur={() => form.touch(field.key)}>
      <Field
        label={field.label}
        hint={
          error ? (
            <span role="alert" className="font-medium text-[var(--cb-down)]">
              {error}
            </span>
          ) : (
            field.hint
          )
        }
      >
        <SettingControl id={id} field={field} form={form} />
      </Field>
    </div>
  );
}
