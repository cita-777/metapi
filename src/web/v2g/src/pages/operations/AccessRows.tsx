import { useState } from 'react';
import { Drawers } from '@/components/shared/Drawers';
import { Editor, Field } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/controls';
import { useDomainResource } from '@/app/domainResources';
import { getAuthSession } from '../../../../authSession';
import { isRecord } from '../../../../valueHelpers';
import type { SettingsField, SettingsForm } from './settingsForm';
import { FieldRow, SettingRow } from './SettingsRows';
import { api, useOperationsAction } from './useOperations';

export function AdminTokenRow() {
  const [open, setOpen] = useState(false);
  const info = useDomainResource(['settings'], (signal) => api.getAuthInfo({ signal }));
  return (
    <SettingRow label="管理员令牌">
      <div className="flex min-w-0 items-center gap-3">
        <span translate="no" className="cb-muted truncate text-control">
          {info.data?.masked}
        </span>
        <Button variant="secondary" size="sm" aria-label="修改管理员令牌" onClick={() => setOpen(true)}>
          修改
        </Button>
      </div>
      <Drawers>{open && <AdminTokenEditor onClose={() => setOpen(false)} />}</Drawers>
    </SettingRow>
  );
}

function AdminTokenEditor({ onClose }: { onClose: () => void }) {
  const action = useOperationsAction();
  const [draft, setDraft] = useState({ current: '', next: '', repeated: '' });
  const [error, setError] = useState('');
  const field = (key: keyof typeof draft, label: string, hint?: string) => (
    <Field label={label}>
      <Input
        type="password"
        required
        minLength={key === 'next' ? 6 : undefined}
        autoComplete={key === 'current' ? 'current-password' : 'new-password'}
        placeholder={hint}
        value={draft[key]}
        onChange={(event) => setDraft({ ...draft, [key]: event.target.value })}
      />
    </Field>
  );
  const save = async () => {
    // 服务器核对不通过时按登录失效处理，会直接退回登录页，所以先在这里比对。
    if (draft.current.trim() !== getAuthSession().token) {
      setError('当前令牌不对');
      return;
    }
    // 输入时看不到内容，输错一个字就会把自己锁在外面，所以要再确认一次。
    if (draft.next !== draft.repeated) {
      setError('两次输入的新令牌不一样');
      return;
    }
    setError('');
    const result = await action.run(
      (options) => api.changeAuthToken(draft.current.trim(), draft.next.trim(), options),
      [],
      '管理员令牌已更新，其他设备要重新登录',
    );
    if (isRecord(result) && result.success === true) onClose();
  };
  return (
    <Editor
      title="修改管理员令牌"
      draft={draft}
      saveLabel="更新令牌"
      saving={action.busy}
      error={error || action.error}
      onClose={onClose}
      onSave={() => void save()}
    >
      {field('current', '当前令牌')}
      {field('next', '新令牌', '至少 6 个字符')}
      {field('repeated', '再输入一次新令牌')}
    </Editor>
  );
}

/**
 * 白名单里漏掉自己的 IP 会把自己锁在外面，服务器也会拒绝保存，所以直接给出“加入”。
 * 只看有没有逐个列出；用网段包含了自己的 IP 时不用再加，这里只报出 IP，不说一定要加。
 */
export function IpAllowlistRow({ field, form }: { field: SettingsField; form: SettingsForm }) {
  const list = String(form.draft[field.key] ?? '');
  const ip = form.settings?.currentAdminIp;
  const listed = list.split(/[\s,]+/).includes(ip ?? '');
  return (
    <FieldRow
      field={field}
      form={form}
      hint={
        ip && !listed ? (
          <>
            你现在的 IP 是 <span translate="no">{ip}</span>
            <button
              type="button"
              className="relative ml-2 cursor-pointer after:absolute after:-inset-x-2.5 after:-inset-y-2 after:content-[''] font-semibold text-foreground underline underline-offset-4"
              onClick={() => form.set(field.key, `${list.trimEnd()}\n${ip}`.trim())}
            >
              加入
            </button>
          </>
        ) : undefined
      }
    />
  );
}
