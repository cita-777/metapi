import { useState } from 'react';
import { ErrorText } from '@/components/shared/ErrorText';
import { LineLamp, type LampState } from '@/components/shared/Lamps';
import { Button } from '@/components/ui/button';
import type { ImportResult } from '../../../../domain/operationsContracts';
import { isRecord } from '../../../../valueHelpers';
import { api, useOperationsAction } from '../operations/useOperations';
import { ignoredName } from './backupPreview';

const TITLES: Record<ImportResult['outcome'], { text: string; state: LampState }> = {
  complete: { text: '导入完成', state: 'on' },
  partial: { text: '只导入了一部分', state: 'warn' },
  failed: { text: '导入失败', state: 'error' },
};
const SECTION_STATES = {
  notRequested: '备份里没有',
  committed: '已导入',
  failed: '失败',
  notStarted: '没有执行',
};

/** 从 All API Hub 导入时，服务器会说明导入和跳过了多少。 */
function summaryText({ summary }: ImportResult): string {
  if (!summary) return '';
  const { importedSites, importedAccounts, importedProfiles, skippedAccounts, ignoredSections } =
    summary;
  return [
    `导入了 ${importedSites} 个站点、${importedAccounts + importedProfiles} 个连接`,
    skippedAccounts > 0 && `跳过 ${skippedAccounts} 个账号`,
    ignoredSections.length > 0 && `没有导入${ignoredSections.map(ignoredName).join('、')}`,
  ]
    .filter(Boolean)
    .join('，');
}

/** 导入结果。没有收到服务器的结果时传 null。 */
export function ImportOutcome({ result }: { result: ImportResult | null }) {
  const action = useOperationsAction();
  const title = result ? TITLES[result.outcome] : { text: '不确定导入是否完成', state: 'warn' as const };
  // 重新应用成功以后，这一次导入的结果就不再有待生效的设置。
  const [applied, setApplied] = useState<ImportResult | null>(null);
  const pending = result === applied ? 0 : (result?.application.pendingFields.length ?? 0);
  const summary = result && summaryText(result);
  const apply = async () => {
    const response = await action.run(api.applyRuntimeSettings);
    if (isRecord(response) && response.success === true) setApplied(result);
  };
  const detail = result
    ? result.message
    : '没有收到服务器的结果，可能已经导入了一部分，请先核对站点、连接和设置';
  return (
    <section
      aria-label="导入结果"
      role="status"
      className="cb-pane flex flex-wrap items-center gap-x-4 gap-y-3 px-6 py-4 max-sm:px-5"
    >
      <LineLamp state={title.state} />
      <div className="min-w-0 flex-1 basis-64">
        <p className="text-control font-semibold">{title.text}</p>
        {detail !== title.text && (
          <p className="cb-muted mt-0.5 text-xs leading-relaxed break-words">
            {result && result.outcome !== 'complete' ? (
              <ErrorText error={detail} expandable />
            ) : (
              detail
            )}
          </p>
        )}
        {summary && <p className="cb-muted mt-0.5 text-xs leading-relaxed">{summary}</p>}
        {result?.warnings && (
          <ul className="cb-muted mt-0.5 max-h-40 overflow-y-auto text-xs leading-relaxed break-words">
            {result.warnings.map((warning) => (
              <li key={warning}>
                <ErrorText error={warning} expandable />
              </li>
            ))}
          </ul>
        )}
        {action.error && (
          <p role="alert" className="mt-0.5 text-xs text-[var(--cb-down)]">
            <ErrorText error={action.error} expandable />
          </p>
        )}
      </div>
      {result && result.outcome !== 'complete' && (
        <dl className="flex gap-6 text-xs">
          {Object.entries(result.sectionResults).map(([name, status]) => (
            <div key={name}>
              <dt className="cb-faint">{name === 'accounts' ? '账号与路由' : '设置'}</dt>
              <dd className="mt-0.5 font-semibold">{SECTION_STATES[status]}</dd>
            </div>
          ))}
        </dl>
      )}
      {pending > 0 && (
        <Button
          size="sm"
          variant="secondary"
          disabled={action.busy}
          onClick={() => void apply()}
        >
          {`让 ${pending} 项设置生效`}
        </Button>
      )}
    </section>
  );
}
