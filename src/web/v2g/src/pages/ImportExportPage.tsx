import { useState } from 'react';
import { Download } from 'lucide-react';
import { ErrorText } from '@/components/shared/ErrorText';
import { Choice, PageHeading } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { ApiError } from '../../../api';
import type { ImportResult } from '../../../domain/operationsContracts';
import { isRecord } from '../../../valueHelpers';
import { BACKUP_SCOPES, isBackupScope, type BackupScope, type RestoreBackup } from './backup/backupPreview';
import { ImportOutcome } from './backup/ImportOutcome';
import { ImportPanel } from './backup/ImportPanel';
import { WebdavCard } from './backup/WebdavCard';
import { ResourceFeedback } from './management/ResourceFeedback';
import { downloadOperationsJson } from './operations/OperationsUi';
import { api, operationsDomains, useBackup, useOperationsAction } from './operations/useOperations';

export default function ImportExportPage() {
  const resource = useBackup();
  // undefined 是还没有导入过，null 是没有收到结果。
  const [outcome, setOutcome] = useState<ImportResult | null | undefined>(undefined);
  // 两个入口都会覆盖当前数据。共享同一次提交，切换来源也不能在等待回执时再写一次。
  const restore = useOperationsAction();
  const submit: RestoreBackup = async (source) => {
    if (restore.busy) return false;
    setOutcome(undefined);
    let rejected = false;
    const result = await restore.run(async options => {
      try {
        return await ('webdav' in source
          ? api.backup.importWebdav(source.webdav, options)
          : api.backup.import(source.data, options));
      } catch (error) {
        // 校验失败和网盘目标变更都会在导入前返回。其他异常无法排除已提交。
        rejected = error instanceof ApiError && (error.status === 400 || ('webdav' in source && error.status === 409));
        throw error;
      }
    }, operationsDomains, '');
    if (rejected) return false;
    setOutcome(result ?? null);
    return !result || result.committedSections.length > 0;
  };
  return (
    <div className="space-y-5">
      <PageHeading title="导入与导出" />
      {outcome !== undefined
        ? <ImportOutcome result={outcome} />
        : <ResourceFeedback error={restore.error} />}
      <div className="grid gap-5 lg:grid-cols-2">
        <ExportPanel />
        <ImportPanel restore={submit} restoring={restore.busy} />
      </div>
      <ResourceFeedback
        loading={resource.loading}
        error={resource.error}
        retry={() => void resource.reload()}
      />
      {resource.data && <WebdavCard webdav={resource.data} restore={submit} restoring={restore.busy} />}
    </div>
  );
}

function ExportPanel() {
  const action = useOperationsAction();
  const [scope, setScope] = useState<BackupScope>('all');
  const download = async () => {
    const response = await action.run((options) => api.backup.export(scope, options), [], '');
    if (isRecord(response) && 'timestamp' in response)
      downloadOperationsJson(`metapi-${scope}-${new Date().toISOString().slice(0, 10)}`, response);
  };
  return (
    <section
      aria-label="导出备份"
      className="cb-ocean cb-ink flex flex-col gap-4 p-7 max-sm:p-5"
    >
      <h2 className="text-lg font-semibold tracking-[-0.01em]">导出备份</h2>
      <Choice
        tiles
        label="导出范围"
        value={scope}
        options={BACKUP_SCOPES}
        onChange={(value) => {
          if (isBackupScope(value)) setScope(value);
        }}
        className="mt-auto auto-cols-fr grid-flow-col grid-cols-none"
      />
      <div className="flex flex-wrap items-center justify-between gap-4">
        <p className="cb-faint max-w-56 text-xs leading-relaxed">
          {action.error ? (
            <span role="alert" className="text-[var(--cb-down)]">
              <ErrorText error={action.error} expandable />
            </span>
          ) : scope === 'preferences' ? (
            '不含使用日志'
          ) : (
            <>
              文件里有凭据和密钥，请妥善保管
              <br />
              不含使用日志
            </>
          )}
        </p>
        <Button disabled={action.busy} onClick={() => void download()}>
          <Download />
          {action.busy ? '正在生成…' : '下载'}
        </Button>
      </div>
    </section>
  );
}
