import { useEffect, useState } from 'react';
import { z } from 'zod';
import { BACKGROUND_TASK_LOG_LIMIT, backgroundTaskWatchSchema } from '../../../../../shared/backgroundTaskEvents.js';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { refreshCompletedTasks } from '@/app/taskEvents';
import { ApiError, type UpdateCenterConfig, type UpdateCenterStatus } from '../../../../api';
import { SITE_DOCS_URL } from '../../../../docsLink';
import { useI18n } from '../../../../i18n';
import { isRecord } from '../../../../valueHelpers';
import { useDomainResource } from '@/app/domainResources';
import { EnumLabel } from '@/components/shared/EnumLabel';
import { ErrorText, useErrorText } from '@/components/shared/ErrorText';
import { LampStatus, type LampState } from '@/components/shared/Lamps';
import { Choice } from '@/components/shared/ManagementUi';
import { TimeAgo } from '@/components/shared/TimeAgo';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/controls';
import { ResourceFeedback } from '../management/ResourceFeedback';
import { ConfirmAction } from './OperationsUi';
import { SettingRow, SettingsGroup } from './SettingsRows';
import { api, useOperationsAction } from './useOperations';

const acceptedTaskSchema = z.object({
  success: z.literal(true),
  reused: z.boolean().default(false),
  task: z.object({ id: backgroundTaskWatchSchema.shape.taskId }),
});
type SwitchRequest =
  | { id: string; target: string; reused: boolean }
  | { id: null; error?: string };
const WORKING_STATES = ['checking', 'downloading', 'staging', 'switching', 'restarting'];
/** 正常重启用不了这么久，超过后提醒去看一眼服务。 */
const SLOW_RESTART_MS = 70_000;

const sameVersion = (left: string, right: string) =>
  typeof left === 'string' && typeof right === 'string' && left.length > 0 && left.replace(/^v/, '') === right.replace(/^v/, '');

const needsHealthCheck = (status: UpdateCenterStatus) =>
  !status.runningTask && (status.updateState === 'healthy' || status.updateState === 'rolled_back');

/** 版本号下面的一句话：有没有新版本，不能装时为什么。 */
function versionNote(
  status: UpdateCenterStatus,
  formatReason: (value: unknown) => string,
): { state: LampState; text: string } | null {
  const latest = status.latestRelease;
  if (!status.config.enabled) return null;
  if (!latest) return { state: 'off', text: '还没有检查过新版本' };
  if (!status.updateAction) return { state: 'on', text: '已经是最新版本' };
  if (status.canUpdate || !status.supported || status.runningTask || status.restartPending)
    return { state: 'warn', text: `有新版本 ${latest.displayVersion}` };
  const blocked = status.updateBlockedReason
    ? formatReason(status.updateBlockedReason)
    : '但没有适合当前系统的安装包，请拉取新的 Docker 镜像更新';
  return {
    state: 'warn',
    text: `有新版本 ${latest.displayVersion}，${blocked}`,
  };
}

/** 上一次更新为什么没有成功。`reason` 只是说明当前部署不支持升级，在开关下面已经写了。 */
function failureOf(status: UpdateCenterStatus, showPrevious: boolean, rolledBack: boolean): string {
  const { lastError, lastFinishedTask: task } = status;
  if (lastError && lastError !== status.reason)
    return rolledBack
      ? `新版本没有启动成功，已经换回 ${status.currentVersion}：${lastError}`
      : lastError;
  return (showPrevious && task?.status === 'failed' && task.error) || '';
}

export function UpdateCenterPanel() {
  const { language } = useI18n();
  const errorText = useErrorText();
  const action = useOperationsAction();
  // 开关点了就保存，等服务器的新值读回来之前先显示点过的结果。
  const [pending, setPending] = useState<Partial<UpdateCenterConfig>>({});
  const [request, setRequest] = useState<SwitchRequest | null>(null);
  const [observation, setObservation] = useState<{ id: string; status: 'observing' | 'prepared' | 'unknown' | 'failed'; error?: string } | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [logGap, setLogGap] = useState(false);
  const [slow, setSlow] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const resource = useDomainResource(
    ['settings', 'tasks'],
    async (signal) => {
      const status = await api.getUpdateCenterStatus({ signal });
      const health = needsHealthCheck(status)
        ? await api.getRuntimeHealth({ signal }).catch(() => null)
        : null;
      return { status, health };
    },
    { pollIntervalMs: confirming && !slow ? 3000 : undefined },
  );
  const { reload } = resource;
  const status = resource.data?.status;
  const health = resource.data?.health;
  const config = status && { ...status.config, ...pending };
  // 其他标签页可能已经启动下一次切换。只订阅当前运行的任务。
  const activeTaskId = status?.runningTask?.id ?? observation?.id ?? request?.id ?? null;
  const current = observation?.id === activeTaskId ? observation : null;
  const observing = !!activeTaskId && (!current || current.status === 'observing');

  // 刷新期间 resource 保留上次成功读取的数据，不能据此解锁刚提交的操作。
  const settled = !!status && !observing && !status.runningTask && status.restartPending === false
    && !resource.loading && !resource.refreshing && !resource.error && !resource.cancelled;
  // 原任务记录可能已经过期。能否继续操作只看当前服务状态，切换成功仍须核对任务和目标版本。
  const inactive = settled && (status.updateState === 'idle' || status.updateState === 'failed');
  const ready = settled && health?.status === 'ok' && health.ready === true && sameVersion(health.version, status.currentVersion);
  const healthy = ready && status.updateState === 'healthy';
  const rolledBack = ready && status.updateState === 'rolled_back';
  const canSwitch = inactive || healthy || rolledBack;
  // 没有待核实的切换时，即使无法确认进程健康或部署不支持应用内升级，也能检查新版本。
  const working = !!status && WORKING_STATES.includes(status.updateState);
  const canCheck = canSwitch || (settled && !working && !request && !activeTaskId);

  const lastFailed = settled && status.lastFinishedTask?.status === 'failed' ? status.lastFinishedTask : null;
  const restarting = !observing && !status?.runningTask && (
    !!status?.restartPending || status?.updateState === 'restarting'
    || (current?.status === 'prepared' && !canSwitch && current.id !== lastFailed?.id)
  );

  // 接手新任务只改变订阅。核实结果仍以本次回执为准，丢失回执时接手的任务也不能替它确认。
  const receipt = request?.id ? request : null;
  const missingReceipt = request?.id === null;
  const trackingReceipt = !!receipt && receipt.id === activeTaskId;
  const resultTaskId = receipt?.id ?? activeTaskId;
  const matches = !!resultTaskId && status?.runtime?.taskId === resultTaskId;
  const fromSubscription = current?.id === resultTaskId ? current : null;
  // 指针恢复成功后 runtime.taskId 会清空，仍能用最后完成的任务编号核对失败回执。
  const fromHistory = lastFailed?.id === resultTaskId ? lastFailed : null;
  const failed = fromSubscription?.status === 'failed' || !!fromHistory
    || (settled && matches && status.updateState === 'failed');
  const showPrevious = !action.busy && !action.error && !request && !activeTaskId;
  const failure = fromSubscription?.error || (fromHistory && (fromHistory.error || '后台任务失败'))
    || (settled && (showPrevious || (matches && ['failed', 'rolled_back'].includes(status.updateState)))
      ? failureOf(status, showPrevious, rolledBack) : '');
  const verified = healthy && !failed && matches && receipt && sameVersion(status.currentVersion, receipt.target);
  const resultKnown = !missingReceipt && (verified || failed || (rolledBack && matches));
  const uncertain = !observing && !resultKnown && (
    current?.status === 'unknown' || (!!request && (!trackingReceipt || canSwitch))
    || (current?.status === 'prepared' && (inactive || (ready && !matches)))
  );
  // 读取被取消或操作报错遮住了读取错误时，ResourceFeedback 不会提供重试按钮。
  const retryStatus = resource.cancelled || (resource.error && action.error);
  const verifyNotice = uncertain || slow
    ? '暂时无法确认任务结果，请刷新核实，勿重复提交'
    : retryStatus || (settled && needsHealthCheck(status) && !ready && !restarting)
      ? '暂时无法确认当前版本是否就绪'
      : null;
  const switching = trackingReceipt && !slow && (observing || (current?.status === 'prepared' && restarting));
  const submissionError = missingReceipt && !activeTaskId && !healthy && !rolledBack && !restarting ? request.error : '';

  useEffect(() => {
    setConfirming(restarting);
    setSlow(false);
    if (!restarting) return;
    const timer = window.setTimeout(() => setSlow(true), SLOW_RESTART_MS);
    return () => window.clearTimeout(timer);
  }, [restarting, activeTaskId]);

  useEffect(() => {
    if (!activeTaskId || !observing) return;
    const controller = new AbortController();
    const session = getAuthSession();
    const valid = () => !controller.signal.aborted && isCurrentAuthSession(session);
    // 其他刷新可能比终态先读到空的 runningTask，保留当前订阅直到收到结果。
    setObservation({ id: activeTaskId, status: 'observing' });
    setLogs([]);
    setLogGap(false);
    void api.watchTask(activeTaskId, {
      signal: controller.signal,
      onLogs: (entries, gap) => {
        if (!valid()) return;
        if (gap) setLogGap(true);
        setLogs(items => [...(gap ? [] : items), ...entries.map(entry => entry.message)].slice(-BACKGROUND_TASK_LOG_LIMIT));
      },
    }).then(task => {
      if (!valid()) return;
      setObservation(task.status === 'failed'
        ? { id: task.id, status: 'failed', error: task.error || task.message }
        : { id: task.id, status: 'prepared' });
      refreshCompletedTasks(session, [task.id + ':' + task.revision], ['tasks']);
      // 复用任务的终态可能已在别处失效，本面板仍要核实重启后的状态。
      void reload({ silent: true, dedupe: true });
    }, () => {
      if (!valid()) return;
      setObservation({ id: activeTaskId, status: 'unknown' });
      // 重启可能早于终态送达。先按需核实一次，只有明确处于重启过程才继续有限确认。
      void reload({ silent: true });
    });
    return () => controller.abort();
  }, [activeTaskId, observing, reload]);

  const check = () => action.run(api.checkUpdateCenter, ['settings'], '已经检查过新版本');
  const configure = async (change: Partial<UpdateCenterConfig>) => {
    if (!config) return;
    setPending(change);
    const result = await action.run(
      (options) => api.saveUpdateCenterConfig({ ...config, ...change }, options),
      ['settings'],
      '设置已保存',
    );
    await resource.reload({ silent: true, dedupe: true });
    setPending({});
    // 刚打开或换了渠道，接下来一定是想看有没有新版本。
    if (isRecord(result) && result.success === true && (change.enabled || change.channel))
      await check();
  };
  const start = async (kind: 'update' | 'rollback', target: string) => {
    const session = getAuthSession();
    await action.run(async (options) => {
      resource.cancel();
      setRequest(null);
      setObservation(null);
      setLogs([]);
      setLogGap(false);
      let result: unknown;
      let error: string | undefined;
      try {
        const submit = kind === 'update' ? api.deployUpdateCenter : api.rollbackUpdateCenter;
        result = await submit({ targetVersion: target }, options);
      } catch (cause) {
        if (cause instanceof ApiError) {
          if (cause.status >= 400 && cause.status < 500 && cause.status !== 408) throw cause;
          error = cause.message;
        }
      }
      if (options.signal?.aborted || !isCurrentAuthSession(session)) return;
      if (isRecord(result) && result.success === false) return { success: false, message: result.message };
      const accepted = acceptedTaskSchema.safeParse(result);
      if (accepted.success) {
        setRequest({ id: accepted.data.task.id, target, reused: accepted.data.reused });
      } else {
        // 服务可能已经开始切换。丢失或无法识别的回执只能通过状态接口核实。
        setRequest({ id: null, error });
        void reload({ silent: true });
      }
      return {};
    }, [], '');
  };
  const latest = status?.latestRelease;
  const note = status && versionNote(status, errorText);
  const otherVersions = status?.installedVersions.filter((version) => !version.current) ?? [];
  const shownLogs =
    logs.length > 0 ? logs : (status?.runningTask?.logs?.map((entry) => entry.message) ?? []);

  return (
    <>
      <ResourceFeedback
        loading={resource.loading}
        // 切换版本时服务会重启，这期间读取失败是正常的。
        error={action.error || submissionError || (switching ? null : resource.error)}
        notice={
          verified
            ? `已经在运行 ${receipt.target}，请刷新页面`
            : switching
              ? receipt.reused ? '任务已开始，正在等待结果…' : `正在切换到 ${receipt.target}，服务会重启，页面可能短暂断开`
              : action.notice
        }
        retry={action.error ? undefined : () => void resource.reload()}
      />
      {status && config && (
        <>
          <section
            aria-label="当前版本"
            className="cb-ocean cb-ink flex flex-wrap items-end justify-between gap-x-8 gap-y-6 p-7 max-sm:p-6"
          >
            <div className="min-w-0">
              <p
                translate="no"
                className="text-[2.5rem] leading-none font-semibold tracking-[-0.04em] break-words max-sm:text-[2rem]"
              >
                {status.currentVersion}
              </p>
              {(working || note) && (
                <p
                  role={working ? 'status' : undefined}
                  className="cb-muted mt-4 text-xs leading-relaxed"
                >
                  {working ? (
                    <LampStatus state="warn">
                      <EnumLabel kind="updateState" value={status.updateState} />…
                    </LampStatus>
                  ) : (
                    note && <LampStatus state={note.state}>{note.text}</LampStatus>
                  )}
                  {latest?.publishedAt && status.updateAction && !working && (
                    <TimeAgo value={latest.publishedAt} label="发布于" className="cb-faint ml-3" />
                  )}
                  {latest?.url && status.updateAction && !working && (
                    <a
                      className="ml-3 font-semibold text-foreground underline underline-offset-4"
                      href={latest.url}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      更新说明
                    </a>
                  )}
                </p>
              )}
            </div>
            {config.enabled && (
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={action.busy || !canCheck}
                  onClick={() => void check()}
                >
                  检查更新
                </Button>
                {latest && status.canUpdate && (
                  <ConfirmAction
                    variant="default"
                    title={`${status.updateAction === 'switch' ? '切换到正式版' : '升级到'} ${latest.displayVersion}`}
                    description="安装后会重启服务，正在处理的请求会中断。建议先导出一份备份。"
                    confirmLabel="开始安装"
                    busy={action.busy || !canSwitch}
                    onConfirm={() => start('update', latest.rawVersion)}
                  >
                    {status.updateAction === 'switch' ? '切换到正式版' : '升级'}
                  </ConfirmAction>
                )}
              </div>
            )}
          </section>
          {slow && (
            <p role="status" className="cb-pane px-6 py-4 text-control font-semibold max-sm:px-5">
              重启比平时久，请检查服务是否在运行，必要时手动重启
            </p>
          )}
          {failure && !restarting && <ResourceFeedback error={failure} />}
          {logGap && <p role="status" className="cb-muted px-1 text-xs">较早的日志已清除，仅显示最近的记录</p>}
          {verifyNotice && (
            <div role="status" className="flex flex-wrap items-center gap-2 text-control">
              {verifyNotice}
              <Button variant="secondary" size="sm" onClick={() => void reload()}>刷新核实</Button>
            </div>
          )}
          {shownLogs.length > 0 && (
            <pre className="cb-well max-h-72 overflow-auto rounded-[18px] p-4 text-xs leading-relaxed break-words whitespace-pre-wrap">
              {shownLogs.join('\n')}
            </pre>
          )}
          <SettingsGroup>
            <SettingRow
              id="update-center-enabled"
              label="启用更新中心"
              hint={
                status.supported ? undefined : (
                  <>
                    {`当前部署方式不能在应用内升级：${errorText(status.reason)}。请按`}
                    <a
                      className="mx-1 font-semibold text-foreground underline underline-offset-4"
                      href={`${SITE_DOCS_URL}${language === 'zh' ? '/zh' : ''}/deployment`}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      部署文档
                    </a>
                    更新。
                  </>
                )
              }
            >
              <Switch
                id="update-center-enabled"
                checked={config.enabled}
                disabled={action.busy}
                onCheckedChange={(enabled) => void configure({ enabled })}
              />
            </SettingRow>
            {config.enabled && (
              <SettingRow
                id="update-center-auto-check"
                label="自动检查"
                hint="发现新版本时发送通知，不会自动安装"
              >
                <Switch
                  id="update-center-auto-check"
                  checked={config.autoCheck}
                  disabled={action.busy}
                  onCheckedChange={(autoCheck) => void configure({ autoCheck })}
                />
              </SettingRow>
            )}
            {config.enabled && (
              <SettingRow label="发布渠道" layout="field">
                <Choice
                  tiles
                  label="发布渠道"
                  value={config.channel}
                  disabled={action.busy}
                  options={[
                    { value: 'stable', label: '正式版' },
                    { value: 'development', label: '开发版' },
                  ]}
                  onChange={(channel) => {
                    if (channel !== config.channel)
                      void configure({
                        channel: channel === 'development' ? 'development' : 'stable',
                      });
                  }}
                />
              </SettingRow>
            )}
          </SettingsGroup>
          {otherVersions.length > 0 && (
            <SettingsGroup>
              {otherVersions.map((version) => (
                <SettingRow
                  key={version.version}
                  label={version.version}
                  hint={
                    version.switchBlockedReason ? (
                      <ErrorText error={version.switchBlockedReason} />
                    ) : version.previous ? (
                      '上一版本'
                    ) : (
                      '已安装'
                    )
                  }
                >
                  <ConfirmAction
                    title={`换回 ${version.version}`}
                    description="切换后会重启服务，正在处理的请求会中断。"
                    confirmLabel="切换并重启"
                    busy={action.busy || !canSwitch || !status.canRollback || !!version.switchBlockedReason}
                    onConfirm={() => start('rollback', version.version)}
                  >
                    换回
                  </ConfirmAction>
                </SettingRow>
              ))}
            </SettingsGroup>
          )}
        </>
      )}
    </>
  );
}
