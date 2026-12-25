import { useState } from 'react';
import { Download } from 'lucide-react';
import { ErrorText } from '@/components/shared/ErrorText';
import { Choice, PageHeading } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { importResultSchema, type ImportResult } from '../../../domain/operationsContracts';
import { isRecord } from '../../../valueHelpers';
import { BACKUP_SCOPES, isBackupScope, type BackupScope } from './backup/backupPreview';
import { ImportOutcome } from './backup/ImportOutcome';
import { ImportPanel } from './backup/ImportPanel';
import { WebdavCard } from './backup/WebdavCard';
import { ResourceFeedback } from './management/ResourceFeedback';
import { downloadOperationsJson } from './operations/OperationsUi';
import { api, useBackup, useOperationsAction } from './operations/useOperations';

export default function ImportExportPage() {
  const resource = useBackup();
  // undefined 是还没有导入过，null 是没有收到结果。
  const [outcome, setOutcome] = useState<ImportResult | null | undefined>(undefined);
  /** 返回这份备份是否已经全部写入。 */
  const finishImport = (response: unknown) => {
    const parsed = importResultSchema.safeParse(response);
    setOutcome(parsed.success ? parsed.data : null);
    return parsed.success && (parsed.data.success || parsed.data.allImported === true);
  };
  return (
    <div className="space-y-5">
      <PageHeading title="导入与导出" />
      {outcome !== undefined && <ImportOutcome result={outcome} />}
      <div className="grid gap-5 lg:grid-cols-2">
        <ExportPanel />
        <ImportPanel onResult={finishImport} />
      </div>
      <ResourceFeedback
        loading={resource.loading}
        error={resource.error}
        retry={() => void resource.reload()}
      />
      {resource.data && <WebdavCard webdav={resource.data} onResult={finishImport} />}
    </div>
  );
}

function ExportPanel() {
  const action = useOperationsAction();
  const [scope, setScope] = useState<BackupScope>('all');
  const download = async () => {
    const response = await action.run((options) => api.exportBackup(scope, options), [], '');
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
