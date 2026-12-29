import { useEffect, useState } from 'react';
import { refreshCompletedTasks } from '@/app/taskEvents';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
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

const WARNINGS: Record<NonNullable<ImportResult['warningCodes']>[number], string> = {
  recreateOauthRouteUnits: '相关通道已按账号恢复，请重新创建 OAuth 路由单元',
  webdavSyncTimeNotSaved: '备份已导入，但 WebDAV 同步时间未保存，无需再次导入',
  reviewSkippedEntries: '请检查跳过的账号或凭据，补全站点地址和登录信息',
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
  // 重新应用成功以后，这一次导入的结果就不再有待生效的设置。
  const [applied, setApplied] = useState<ImportResult | null>(null);
  const fields = result?.application.pendingFields ?? [];
  const pending = result === applied ? 0 : fields.filter((name) =>
    name !== 'routeRefresh' && name !== 'backup_webdav_config_v1').length;
  const webdavPending = fields.includes('backup_webdav_config_v1');
  function importTitle(): { text: string; state: LampState } {
    if (!result) return { text: '不确定导入是否完成', state: 'warn' };
    if (!result.allImported) return TITLES[result.outcome];
    if (pending || webdavPending || (result !== applied && result.application.state === 'failed')) return { text: '数据已导入，设置待生效', state: 'warn' };
    if (fields.includes('routeRefresh')) return { text: '数据已导入', state: 'warn' };
    return TITLES.complete;
  }
  const title = importTitle();
  const summary = result && summaryText(result);
  const apply = async () => {
    const response = await action.run(api.settings.applyPending);
    if (isRecord(response) && response.success === true) setApplied(result);
  };
  const detail = result?.allImported ? null
    : result?.message ?? '没有收到服务器的结果，可能已经导入了一部分，请先核对站点、连接和设置';
  return (
    <section
      aria-label="导入结果"
      role="status"
      className="cb-pane flex flex-wrap items-center gap-x-4 gap-y-3 px-6 py-4 max-sm:px-5"
    >
      <LineLamp state={title.state} />
      <div className="min-w-0 flex-1 basis-64">
        <p className="text-control font-semibold">{title.text}</p>
        {detail && detail !== title.text && (
          <p className="cb-muted mt-0.5 text-xs leading-relaxed break-words">
            {result ? <ErrorText error={detail} expandable /> : detail}
          </p>
        )}
        {summary && <p className="cb-muted mt-0.5 text-xs leading-relaxed">{summary}</p>}
        {result?.warningCodes?.map(code => (
          <p key={code} className="cb-muted mt-0.5 text-xs leading-relaxed">{WARNINGS[code]}</p>
        ))}
        {result && !result.warningCodes?.length && result.warningCount > 0 && (
          <p className="cb-muted mt-0.5 text-xs">{`导入有 ${result.warningCount} 项提醒，请核对导入结果`}</p>
        )}
        {webdavPending && (
          <p className="cb-muted mt-0.5 text-xs">重启服务后 WebDAV 设置才会生效</p>
        )}
        {result?.sectionResults.accounts === 'committed' && (
          result.routeRefresh
            ? <RouteRefresh key={result.routeRefresh.taskId} taskId={result.routeRefresh.taskId} />
            : <p className="cb-muted mt-0.5 text-xs">路由重建未启动，请到路由页重新生成</p>
        )}
        {action.error && (
          <p role="alert" className="mt-0.5 text-xs text-[var(--cb-down)]">
            <ErrorText error={action.error} expandable />
          </p>
        )}
      </div>
      {result && !result.allImported && (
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

/** 已导入的连接保留，重建失败也不能重发导入。 */
function RouteRefresh({ taskId }: { taskId: string }) {
  const [status, setStatus] = useState('正在刷新模型和路由…');
  useEffect(() => {
    const controller = new AbortController();
    const session = getAuthSession();
    const signal = AbortSignal.any([controller.signal, session.signal]);
    void api.watchTask(taskId, { signal }).then((task) => {
      if (signal.aborted || !isCurrentAuthSession(session)) return;
      refreshCompletedTasks(session, [task.id + ':' + task.revision], ['routes', 'models', 'accounts']);
      setStatus(task.status === 'failed' ? '路由重建失败，请到路由页重新生成' : '模型和路由已刷新');
    }, () => {
      if (!signal.aborted && isCurrentAuthSession(session)) setStatus('路由重建结果未确认，请到路由页核实');
    });
    return () => controller.abort();
  }, [taskId]);
  return <p className="cb-muted mt-0.5 text-xs">{status}</p>;
}
