import { useEffect, useRef, useState } from 'react';
import { FileJson2, X } from 'lucide-react';
import { ErrorText } from '@/components/shared/ErrorText';
import { FileDrop } from '@/components/shared/FilePicker';
import { SpecFigures } from '@/components/shared/Specs';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/primitives';
import { formatDateTimeLocal, formatInteger } from '../../../../domain/displayFormat';
import { ConfirmAction } from '../operations/OperationsUi';
import { api, operationsDomains, useOperationsAction } from '../operations/useOperations';
import {
  MAX_BACKUP_BYTES,
  overwriteWarning,
  previewBackup,
  type BackupPreview,
} from './backupPreview';

/** 选好文件先核对里面有什么，再确认导入。结果由页面显示。 */
export function ImportPanel({ onResult }: { onResult: (response: unknown) => boolean }) {
  const action = useOperationsAction();
  const [name, setName] = useState('');
  const [pasted, setPasted] = useState<string | null>(null);
  const [preview, setPreview] = useState<BackupPreview | null>(null);
  const [error, setError] = useState('');
  // 每换一次内容就加一。读取文件或导入期间内容又换了时，旧的结果不再生效。
  const revision = useRef(0);
  useEffect(
    () => () => {
      revision.current += 1;
    },
    [],
  );
  const reset = () => {
    revision.current += 1;
    setName('');
    setPreview(null);
    setError('');
  };
  const inspect = (text: string) => {
    try {
      setPreview(previewBackup(text));
      setError('');
    } catch (failure) {
      setPreview(null);
      setError(failure instanceof Error ? failure.message : '备份格式无效');
    }
  };
  const selectFile = async (file: File) => {
    reset();
    const current = revision.current;
    setName(file.name);
    setPasted(null);
    if (file.size > MAX_BACKUP_BYTES) {
      setError('备份文件不能超过 15 MiB');
      return;
    }
    try {
      const text = await file.text();
      if (current === revision.current) inspect(text);
    } catch {
      if (current === revision.current) setError('无法读取备份文件');
    }
  };
  const submit = async () => {
    if (!preview) return;
    const current = revision.current;
    const imported = onResult(
      await action.run((options) => api.importBackup(preview.root, options), operationsDomains, ''),
    );
    // 只有全部导入才收起这份内容；失败时留着，可以重试。
    if (!imported || current !== revision.current) return;
    reset();
    setPasted(null);
  };
  const settingsOnly = preview?.sites === null && preview.accounts === null;
  return (
    <section aria-label="导入备份" className="cb-pane flex min-w-0 flex-col gap-4 p-7 max-sm:p-5">
      <h2 className="text-lg font-semibold tracking-[-0.01em]">导入备份</h2>
      {preview ? (
        <div className="flex flex-1 flex-col gap-4">
          <div className="flex min-w-0 items-center gap-3">
            <FileJson2 aria-hidden="true" className="size-6 shrink-0" strokeWidth={1.5} />
            <div className="min-w-0 flex-1">
              <p translate="no" className="truncate text-control font-semibold">
                {name || '粘贴的内容'}
              </p>
              {preview.time && (
                <p className="cb-faint text-xs">{`导出于 ${formatDateTimeLocal(preview.time)}`}</p>
              )}
            </div>
            <Button
              size="icon-xs"
              variant="ghost"
              aria-label="换一份备份"
              title="换一份备份"
              disabled={action.busy}
              onClick={reset}
            >
              <X />
            </Button>
          </div>
          <SpecFigures
            items={[
              { label: '站点', value: preview.sites !== null && formatInteger(preview.sites) },
              { label: '连接', value: preview.accounts !== null && formatInteger(preview.accounts) },
              { label: '设置', value: preview.settings !== null && formatInteger(preview.settings) },
            ]}
          />
          {(preview.extras.length > 0 || preview.ignored.length > 0) && (
            <p className="cb-faint text-xs leading-relaxed">
              {preview.extras.length > 0 && `还有 ${preview.extras.join('、')}`}
              {preview.ignored.length > 0 && `不会导入${preview.ignored.join('、')}`}
            </p>
          )}
          <div className="mt-auto flex justify-end">
            <ConfirmAction
              variant="default"
              title="导入并覆盖现有内容？"
              confirmLabel="导入并覆盖"
              destructive
              busy={action.busy}
              description={overwriteWarning(settingsOnly ? 'preferences' : 'all')}
              onConfirm={submit}
            >
              {action.busy ? '正在导入…' : '导入'}
            </ConfirmAction>
          </div>
        </div>
      ) : pasted !== null ? (
        <div className="flex flex-1 flex-col gap-3">
          <Textarea
            autoFocus
            aria-label="备份内容"
            placeholder="粘贴备份文件的全部内容"
            className="max-h-72 min-h-30 flex-1 font-mono text-xs md:text-xs"
            value={pasted}
            onChange={(event) => {
              reset();
              setPasted(event.target.value);
            }}
          />
          <div className="flex justify-between gap-2">
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                reset();
                setPasted(null);
              }}
            >
              改用文件
            </Button>
            <Button size="sm" disabled={!pasted.trim()} onClick={() => inspect(pasted)}>
              核对内容
            </Button>
          </div>
        </div>
      ) : (
        <>
          <FileDrop
            label="选择备份文件"
            hint="或者拖到这里，支持 Metapi 和 All API Hub"
            accept="application/json,.json"
            onFile={(file) => void selectFile(file)}
            className="min-h-34 flex-1"
          />
          <Button size="sm" variant="ghost" className="-my-1 self-center" onClick={() => setPasted('')}>
            粘贴内容
          </Button>
        </>
      )}
      {(error || action.error) && (
        <p role="alert" className="text-xs leading-relaxed font-medium break-words text-[var(--cb-down)]">
          {name && error && (
            <span translate="no" className="mr-1">
              {name}：
            </span>
          )}
          <ErrorText error={error || action.error} expandable />
        </p>
      )}
    </section>
  );
}
