import { useId, useState } from 'react';
import { CloudUpload } from 'lucide-react';
import { Drawers } from '@/components/shared/Drawers';
import { ErrorText } from '@/components/shared/ErrorText';
import { LampStatus } from '@/components/shared/Lamps';
import { Choice, ConfirmButton, Editor, Field, Toggle } from '@/components/shared/ManagementUi';
import { TimeAgo } from '@/components/shared/TimeAgo';
import { Button } from '@/components/ui/button';
import { Input, Switch } from '@/components/ui/controls';
import { isRecord } from '../../../../valueHelpers';
import { CronField, cronLabel } from '../operations/CronField';
import { ConfirmAction } from '../operations/OperationsUi';
import {
  api,
  useOperationsAction,
  type useBackup,
} from '../operations/useOperations';
import { BACKUP_SCOPES, isBackupScope, type RestoreBackup } from './backupPreview';

type Webdav = NonNullable<ReturnType<typeof useBackup>['data']>;
type WebdavPatch = Partial<Webdav['config']> & { password?: string; clearPassword?: boolean };

function saveWebdav(config: Webdav['config'], patch: WebdavPatch) {
  const { enabled, fileUrl, username, exportType, autoSyncEnabled, autoSyncCron, password, clearPassword } =
    { ...config, ...patch };
  return (options: Parameters<typeof api.backup.saveWebdav>[1]) =>
    api.backup.saveWebdav(
      {
        enabled,
        fileUrl,
        username,
        password: password || undefined,
        clearPassword,
        exportType,
        // 服务器不接受“WebDAV 关闭、定时上传打开”的组合。
        autoSyncEnabled: enabled && autoSyncEnabled,
        autoSyncCron,
      },
      options,
    );
}

export function WebdavCard({
  webdav: { config, state },
  restore,
  restoring,
}: {
  webdav: Webdav;
  restore: RestoreBackup;
  restoring: boolean;
}) {
  const action = useOperationsAction();
  const [editing, setEditing] = useState(false);
  const editor = <Drawers>{editing && <WebdavEditor config={config} onClose={() => setEditing(false)} />}</Drawers>;
  const target = { fileUrl: config.fileUrl, username: config.username, exportType: config.exportType };
  // 上传和恢复都会更新这个时间，所以不写成“上传”。
  const synced = state.lastSyncAt && (
    <>
      上次同步 <TimeAgo value={state.lastSyncAt} />
    </>
  );
  if (!config.fileUrl && !config.enabled)
    return (
      <>
        <button
          type="button"
          disabled={restoring}
          onClick={() => setEditing(true)}
          className="cb-socket flex w-full cursor-pointer items-center gap-4 rounded-[22px]! px-7 py-6 text-left text-(--cb-muted) outline-none focus-visible:ring-3 focus-visible:ring-ring/40 max-sm:px-5"
        >
          <CloudUpload aria-hidden="true" className="size-6 shrink-0" strokeWidth={1.75} />
          <span className="min-w-0">
            <span className="block text-base font-semibold">WebDAV 备份</span>
            <span className="cb-faint mt-0.5 block text-xs">定时把备份上传到网盘</span>
          </span>
        </button>
        {editor}
      </>
    );
  return (
    <section
      aria-label="WebDAV 备份"
      className="cb-pane flex flex-wrap items-center gap-x-4 gap-y-4 px-7 py-5 max-sm:px-5"
    >
      <CloudUpload
        aria-hidden="true"
        className="size-6 shrink-0"
        strokeWidth={1.75}
        data-dim={!config.enabled}
      />
      <div className="min-w-0 flex-1 basis-56" data-dim={!config.enabled}>
        <h2 className="text-base font-semibold">WebDAV 备份</h2>
        <p className="cb-muted mt-1 flex flex-wrap gap-x-3 text-xs leading-relaxed break-words">
          <span className="min-w-0">
            {action.error || state.lastError ? (
              <LampStatus state="error">
                <span role="alert">
                  <ErrorText error={action.error || state.lastError} expandable />
                </span>
              </LampStatus>
            ) : state.lastSyncAt ? (
              <LampStatus state="on">{synced}</LampStatus>
            ) : (
              '还没有上传过'
            )}
          </span>
          {/* 出错时更要知道网盘里那一份是什么时候的。 */}
          {(action.error || state.lastError) && state.lastSyncAt && <span>{synced}</span>}
          {state.schedulePending ? (
            <span role="alert">定时上传设置已保存，尚未生效。请重启服务后核对。</span>
          ) : config.autoSyncEnabled && <span>{`自动上传：${cronLabel(config.autoSyncCron)}`}</span>}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {config.enabled && (
          <>
            <Button
              size="sm"
              variant="secondary"
              disabled={action.busy || restoring}
              onClick={() =>
                void action.run(
                  async (options) => {
                    const result = await api.backup.exportWebdav(target, options);
                    if (!result.stateSaved) throw new Error('已上传到 WebDAV，但本地同步时间未保存');
                    return result;
                  },
                  ['settings'],
                  '已上传到 WebDAV',
                )
              }
            >
              立即上传
            </Button>
            <ConfirmAction
              key={JSON.stringify(target)}
              title="从 WebDAV 恢复"
              destructive
              confirmLabel="恢复并覆盖"
              busy={action.busy || restoring}
              description={
                <>
                  <span translate="no" dir="ltr" className="cb-muted mb-3 block text-xs select-text">{target.fileUrl}</span>
                  恢复范围由网盘文件决定。若含连接数据，将替换全部站点、连接、令牌、路由和密钥。若含设置，将覆盖同名设置。无法撤销。
                </>
              }
              onConfirm={async () => {
                await restore({ webdav: target });
              }}
            >
              恢复
            </ConfirmAction>
          </>
        )}
        <Button size="sm" variant="ghost" disabled={action.busy || restoring} onClick={() => setEditing(true)}>
          设置
        </Button>
        <Switch
          aria-label="启用 WebDAV 备份"
          className="ml-2"
          checked={config.enabled}
          disabled={action.busy || restoring}
          onCheckedChange={(enabled) => {
            if (enabled && !config.fileUrl) setEditing(true);
            else
              void action.run(
                saveWebdav(config, { enabled }),
                ['settings'],
                enabled ? '已启用 WebDAV 备份' : '已停用 WebDAV 备份',
              );
          }}
        />
      </div>
      {editor}
    </section>
  );
}

function WebdavEditor({ config, onClose }: { config: Webdav['config']; onClose: () => void }) {
  const id = useId();
  const action = useOperationsAction();
  const [draft, setDraft] = useState({ ...config, password: '', clearPassword: false });
  const [error, setError] = useState('');
  const patch = (change: Partial<typeof draft>) => setDraft((current) => ({ ...current, ...change }));
  const save = async () => {
    if (!/^https?:\/\/\S+$/i.test(draft.fileUrl.trim())) {
      setError('文件地址要以 http:// 或 https:// 开头');
      return;
    }
    setError('');
    const result = await action.run(
      saveWebdav(config, {
        ...draft,
        fileUrl: draft.fileUrl.trim(),
        // 第一次填完就直接启用。
        enabled: config.enabled || !config.fileUrl,
      }),
      ['settings'],
      '设置已保存',
    );
    if (isRecord(result) && result.success === true) onClose();
  };
  const remove = async () => {
    const result = await action.run(
      saveWebdav(config, {
        enabled: false,
        fileUrl: '',
        username: '',
        clearPassword: true,
      }),
      ['settings'],
      '已移除 WebDAV 备份',
    );
    if (isRecord(result) && result.success === true) onClose();
  };
  return (
    <Editor
      title="WebDAV 备份"
      avatar={<CloudUpload className="size-7" strokeWidth={1.75} />}
      draft={draft}
      saveLabel="保存"
      saving={action.busy}
      error={error || action.error}
      footerStart={
        config.fileUrl && (
          <ConfirmButton
            variant="ghost"
            disabled={action.busy}
            title="移除 WebDAV 备份？"
            description="会清空地址和密码，不再定时上传。网盘里的文件不受影响。"
            confirmLabel="移除"
            onConfirm={() => void remove()}
          >
            移除
          </ConfirmButton>
        )
      }
      onClose={onClose}
      onSave={() => void save()}
    >
      <Field label="文件地址">
        <Input
          required
          placeholder="https://dav.example.com/metapi.json"
          value={draft.fileUrl}
          onChange={(event) => patch({ fileUrl: event.target.value })}
        />
      </Field>
      <div className="grid gap-5 sm:grid-cols-2">
        <Field label="用户名">
          <Input
            autoComplete="off"
            value={draft.username}
            onChange={(event) => patch({ username: event.target.value })}
          />
        </Field>
        <Field
          label="密码"
          action={
            config.hasPassword && (
              <button
                type="button"
                className="cb-muted cursor-pointer text-xs font-semibold hover:text-foreground"
                onClick={() => patch({ clearPassword: !draft.clearPassword, password: '' })}
              >
                {draft.clearPassword ? '撤销清除' : '清除'}
              </button>
            )
          }
        >
          <Input
            type="password"
            autoComplete="new-password"
            disabled={draft.clearPassword}
            placeholder={draft.clearPassword ? '保存后清除' : config.passwordMasked || undefined}
            value={draft.password}
            onChange={(event) => patch({ password: event.target.value })}
          />
        </Field>
      </div>
      <Field group label="备份范围">
        <Choice
          tiles
          label="备份范围"
          value={draft.exportType}
          options={BACKUP_SCOPES}
          onChange={(value) => {
            if (isBackupScope(value)) patch({ exportType: value });
          }}
          className="auto-cols-fr grid-flow-col grid-cols-none"
        />
      </Field>
      <Toggle
        label="定时上传"
        checked={draft.autoSyncEnabled}
        onChange={(autoSyncEnabled) => patch({ autoSyncEnabled })}
      />
      {draft.autoSyncEnabled && (
        <Field group label="上传时间">
          <CronField
            id={id}
            label="上传时间"
            value={draft.autoSyncCron}
            onChange={(autoSyncCron) => patch({ autoSyncCron })}
          />
        </Field>
      )}
    </Editor>
  );
}
