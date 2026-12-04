import { PiStatus } from '../../components/PiMascot.js';
import { updatePiStatus } from '../helpers/piStatus.js';
import { useEffect, useRef, useState, type CSSProperties } from 'react';

import { parseReleaseVersion } from '../../../shared/stableVersion.js';
import { api, type UpdateCenterConfig, type UpdateCenterStatus } from '../../api.js';
import { useToast } from '../../components/Toast.js';
import ModernSelect from '../../components/ModernSelect.js';
import ResponsiveFormGrid from '../../components/ResponsiveFormGrid.js';
import { getSettingsSurfaceStyles } from './settingsSurfaceStyles.js';
import { useIsMobile } from '../../components/useIsMobile.js';
import { buildUpdateReminder, describeUpdateState } from '../helpers/updateCenterPresentation.js';

const DEFAULT_CONFIG: UpdateCenterConfig = {
  enabled: false,
  channel: 'stable',
  autoCheck: false,
};

const valueStyle: CSSProperties = {
  fontSize: 14,
  fontWeight: 600,
  color: 'var(--color-text-primary)',
  lineHeight: 1.45,
};

function sameConfig(left: UpdateCenterConfig, right: UpdateCenterConfig): boolean {
  return left.enabled === right.enabled && left.channel === right.channel && left.autoCheck === right.autoCheck;
}

function formatTime(value?: string | null): string {
  if (!value) return '暂无记录';
  const timestamp = Date.parse(value.includes(' ') ? `${value.replace(' ', 'T')}Z` : value);
  return Number.isFinite(timestamp)
    ? new Date(timestamp).toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })
    : value;
}

function errorMessage(error: unknown): string {
  return error instanceof Error && error.message ? error.message : '更新中心请求失败';
}

function taskLabel(status?: string | null): string {
  switch (status) {
    case 'pending': return '排队中';
    case 'running': return '执行中';
    case 'checking': return '检查中';
    case 'downloading': return '下载中';
    case 'staging': return '正在校验';
    case 'switching': return '正在切换';
    case 'restarting': return '等待重启确认';
    case 'healthy':
    case 'succeeded': return '已完成';
    case 'failed': return '失败';
    case 'rolled_back': return '已回滚';
    case 'unsupported': return '暂不支持';
    default: return '空闲';
  }
}

export default function UpdateCenterSection() {
  const toast = useToast();
  const isMobile = useIsMobile();
  const {
    settingsModernCardStyle: cardStyle,
    settingsModernHeaderStyle: headerStyle,
    settingsModernTitleBlockStyle: titleBlockStyle,
    settingsModernTitleStyle: titleStyle,
    settingsModernDescriptionStyle: hintStyle,
    settingsModernFieldCardStyle: panelStyle,
    settingsModernFieldLabelStyle: labelStyle,
    settingsModernToggleStyle: toggleStyle,
    settingsModernToggleCopyStyle: toggleCopyStyle,
    settingsModernActionsStyle: actionsStyle,
  } = getSettingsSurfaceStyles(isMobile);
  const [loading, setLoading] = useState(true);
  const [statusReadError, setStatusReadError] = useState(false);
  const [saving, setSaving] = useState(false);
  const [checking, setChecking] = useState(false);
  const [working, setWorking] = useState(false);
  const [status, setStatus] = useState<UpdateCenterStatus | null>(null);
  const [config, setConfig] = useState<UpdateCenterConfig>(DEFAULT_CONFIG);
  const [monitoringTimedOut, setMonitoringTimedOut] = useState(false);
  const monitoringTimedOutRef = useRef(false);
  const savedConfigRef = useRef<UpdateCenterConfig | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [taskStatus, setTaskStatus] = useState('');
  const streamAbortRef = useRef<AbortController | null>(null);
  const pollTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const pollStopTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef(false);
  const observedTaskRef = useRef(false);
  const savingRef = useRef(false);
  const statusRequestRef = useRef<Promise<UpdateCenterStatus> | null>(null);
  const checkRequestRef = useRef<Promise<UpdateCenterStatus> | null>(null);
  const statusRequestSequenceRef = useRef(0);

  const stopPolling = () => {
    if (pollTimerRef.current) clearInterval(pollTimerRef.current);
    if (pollStopTimerRef.current) clearTimeout(pollStopTimerRef.current);
    pollTimerRef.current = null;
    pollStopTimerRef.current = null;
  };

  const applyStatus = (next: UpdateCenterStatus) => {
    if (!mountedRef.current) return;
    if (next.runningTask || next.lastFinishedTask || next.runtime?.taskId || next.restartPending) observedTaskRef.current = true;
    setStatus(next);
    setStatusReadError(false);
    const savedBefore = savedConfigRef.current;
    const savedNext = next.config || DEFAULT_CONFIG;
    setConfig((draft) => !savedBefore || sameConfig(draft, savedBefore) ? savedNext : draft);
    savedConfigRef.current = savedNext;
    if (next.runningTask) {
      const runtimeTracksTask = next.runtime?.taskId === next.runningTask.id;
      const runtimeHasProgress = ['checking', 'downloading', 'staging', 'switching', 'restarting'].includes(next.updateState);
      setTaskStatus(runtimeTracksTask && runtimeHasProgress ? next.updateState : next.runningTask.status);
    } else if (next.restartPending) {
      setTaskStatus('restarting');
    } else if (next.updateState === 'rolled_back') {
      setTaskStatus('rolled_back');
    } else if (next.lastFinishedTask?.status === 'failed') {
      setTaskStatus('failed');
    } else {
      setTaskStatus(next.updateState === 'idle' && next.lastFinishedTask ? next.lastFinishedTask.status : next.updateState);
    }
    if (next.restartPending || next.runningTask) {
      pollUntilSettled();
    } else if (['idle', 'healthy', 'failed', 'rolled_back', 'unsupported'].includes(next.updateState)) {
      stopPolling();
      monitoringTimedOutRef.current = false;
      setMonitoringTimedOut(false);
    }
  };

  const loadStatus = async (showError = true) => {
    if (!mountedRef.current || savingRef.current || statusRequestRef.current || checkRequestRef.current) return;
    const requestSequence = ++statusRequestSequenceRef.current;
    const request = Promise.resolve().then(() => api.getUpdateCenterStatus());
    statusRequestRef.current = request;
    try {
      const next = await request;
      if (!mountedRef.current || requestSequence !== statusRequestSequenceRef.current) return;
      applyStatus(next);
    } catch (error) {
      if (mountedRef.current && requestSequence === statusRequestSequenceRef.current) {
        setStatusReadError(true);
        if (showError) toast.error(errorMessage(error));
      }
    } finally {
      if (statusRequestRef.current === request) statusRequestRef.current = null;
      if (mountedRef.current && requestSequence === statusRequestSequenceRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    mountedRef.current = true;
    void loadStatus();
    return () => {
      mountedRef.current = false;
      statusRequestSequenceRef.current += 1;
      statusRequestRef.current = null;
      checkRequestRef.current = null;
      streamAbortRef.current?.abort();
      stopPolling();
    };
  }, []);

  const checkNow = async () => {
    if (!mountedRef.current || savingRef.current || checkRequestRef.current) return;
    monitoringTimedOutRef.current = false;
    setChecking(true);
    const requestSequence = ++statusRequestSequenceRef.current;
    const request = Promise.resolve().then(() => api.checkUpdateCenter()) as Promise<UpdateCenterStatus>;
    checkRequestRef.current = request;
    try {
      const next = await request;
      if (!mountedRef.current || requestSequence !== statusRequestSequenceRef.current) return;
      applyStatus(next);
      toast.success('已刷新官方 Release 信息');
    } catch (error) {
      if (mountedRef.current && requestSequence === statusRequestSequenceRef.current) {
        setStatusReadError(true);
        toast.error(errorMessage(error));
      }
    } finally {
      if (checkRequestRef.current === request) checkRequestRef.current = null;
      if (mountedRef.current && requestSequence === statusRequestSequenceRef.current) {
        setChecking(false);
        setLoading(false);
      }
    }
  };

  const saveConfig = async () => {
    if (!mountedRef.current || savingRef.current) return;
    savingRef.current = true;
    checkRequestRef.current = null;
    statusRequestRef.current = null;
    const requestSequence = ++statusRequestSequenceRef.current;
    setChecking(false);
    setSaving(true);
    try {
      const response = await api.saveUpdateCenterConfig(config) as { config?: UpdateCenterConfig };
      if (!mountedRef.current) return;
      const nextConfig = response.config || config;
      savedConfigRef.current = nextConfig;
      setConfig(nextConfig);
      // A selected channel changes discovery only; refresh the authoritative cache.
      setStatus((previous) => previous ? { ...previous, config: nextConfig, latestRelease: null, canUpdate: false } : previous);
      let next: UpdateCenterStatus;
      try {
        next = await api.getUpdateCenterStatus();
      } catch (error) {
        if (mountedRef.current && requestSequence === statusRequestSequenceRef.current) {
          setStatusReadError(true);
          toast.error(errorMessage(error));
        }
        return;
      }
      if (mountedRef.current && requestSequence === statusRequestSequenceRef.current) {
        applyStatus(next);
        toast.success('更新中心配置已保存');
      }
    } catch (error) {
      if (mountedRef.current) toast.error(errorMessage(error));
    } finally {
      savingRef.current = false;
      if (mountedRef.current) setSaving(false);
    }
  };

  const pollUntilSettled = () => {
    if (!mountedRef.current || pollTimerRef.current || monitoringTimedOutRef.current) return;
    setMonitoringTimedOut(false);
    pollTimerRef.current = setInterval(() => {
      void loadStatus(false);
    }, 2_000);
    pollStopTimerRef.current = setTimeout(() => {
      if (pollTimerRef.current) {
        clearInterval(pollTimerRef.current);
        pollTimerRef.current = null;
      }
      pollStopTimerRef.current = null;
      monitoringTimedOutRef.current = true;
      if (mountedRef.current) setMonitoringTimedOut(true);
    }, 70_000);
  };

  const runTask = async (kind: 'update' | 'rollback', targetVersion: string) => {
    if (!targetVersion || working || !mountedRef.current) return;
    statusRequestSequenceRef.current += 1;
    monitoringTimedOutRef.current = false;
    setWorking(true);
    setLogs([]);
    setTaskStatus('running');
    streamAbortRef.current?.abort();
    const controller = new AbortController();
    streamAbortRef.current = controller;
    let taskId = '';
    try {
      const response = kind === 'update'
        ? await api.deployUpdateCenter({ targetVersion }) as { task?: { id?: string } }
        : await api.rollbackUpdateCenter({ targetVersion }) as { task?: { id?: string } };
      taskId = String(response.task?.id || '').trim();
      if (!taskId) throw new Error('服务器未返回任务编号');
      observedTaskRef.current = true;
      await api.streamUpdateCenterTaskLogs(taskId, {
        signal: controller.signal,
        onLog: (entry) => {
          if (!mountedRef.current || controller.signal.aborted) return;
          const message = String(entry?.message || '').trim();
          if (message) setLogs((previous) => [...previous, message].slice(-200));
        },
        onDone: (payload) => {
          if (mountedRef.current && !controller.signal.aborted) setTaskStatus(String(payload?.status || 'unknown'));
        },
      });
    } catch (error) {
      if (!mountedRef.current) return;
      if (taskId) {
        try {
          const snapshot = await api.getTask(taskId) as { task?: { status?: string; logs?: Array<{ message?: string }> } };
          if (snapshot.task) {
            setTaskStatus(String(snapshot.task.status || 'unknown'));
            setLogs((snapshot.task.logs || []).map((entry) => String(entry.message || '')).filter(Boolean));
          }
        } catch {
          toast.error(errorMessage(error));
        }
      } else if (!(error instanceof DOMException && error.name === 'AbortError')) {
        toast.error(errorMessage(error));
      }
    } finally {
      if (streamAbortRef.current === controller) streamAbortRef.current = null;
      if (mountedRef.current) {
        setWorking(false);
        if (taskId) pollUntilSettled();
        void loadStatus(false);
      }
    }
  };

  const latest = status?.latestRelease || null;
  const updateState = describeUpdateState({
    enabled: config.enabled,
    supported: !!status?.supported,
    reason: status?.reason,
    currentVersion: status?.currentVersion,
    candidate: latest,
    channel: status?.config.channel,
    blockedReason: status?.updateBlockedReason,
  });
  const reminder = buildUpdateReminder({ currentVersion: status?.currentVersion, latestRelease: latest });
  const runningTask = status?.runningTask;
  const hasTask = observedTaskRef.current || working || logs.length > 0 || ['failed', 'rolled_back'].includes(status?.updateState || '');
  const visibleTaskStatus = hasTask ? taskStatus || status?.updateState || runningTask?.status || 'idle' : null;
  const installedVersions = Array.isArray(status?.installedVersions) ? status.installedVersions : [];
  const configDirty = config.channel !== status?.config.channel;
  const canUpdate = !working && !saving && !configDirty && !!status?.canUpdate && updateState.canDeploy;
  const canRollback = !working && !!status?.canRollback;
  const piStatus = updatePiStatus(status, { readError: statusReadError, checking, working, taskStatus: visibleTaskStatus });

  if (loading) {
    return (
      <div className="card" style={cardStyle} data-settings-card="update-center">
        <div style={{ fontWeight: 600, fontSize: 14 }}>更新中心</div>
        <div style={{ ...hintStyle, marginTop: 6 }}>正在读取本地运行时状态...</div>
      </div>
    );
  }

  return (
    <div className="card" style={cardStyle} data-settings-card="update-center">
      <div style={headerStyle}>
        <div style={titleBlockStyle}>
          <div style={titleStyle}>更新中心</div>
          <div style={hintStyle}>{status?.supported === false && latest ? `发现新版本；${status.reason || "当前运行环境暂不支持应用内安装"}` : reminder.detail}</div>
        </div>
        <span className={`${reminder.badgeClassName} ${reminder.highlight ? 'stat-value-glow' : ''}`.trim()}>{reminder.label}</span>
      </div>
      <PiStatus {...piStatus} />

      {monitoringTimedOut && <div role="status" className="info-tip">
        重启状态监测已超时，请刷新状态确认最终结果。
        <button type="button" className="btn btn-ghost" onClick={() => { monitoringTimedOutRef.current = false; setMonitoringTimedOut(false); void loadStatus(); }}>刷新状态</button>
      </div>}
      <ResponsiveFormGrid columns={3}>
        <div style={panelStyle}>
          <div style={labelStyle}>当前版本</div>
          <div style={{ ...valueStyle, fontFamily: 'var(--font-mono)' }}>{status?.currentVersion || '-'}</div>
          <div style={hintStyle}>实际运行：{(status?.currentChannel || parseReleaseVersion(status?.currentVersion)?.channel) === 'development' ? '开发版' : '正式版'}</div>
        </div>
        <div style={panelStyle}>
          <div style={labelStyle}>{status?.config.channel === 'development' ? '开发通道最新 Release' : '正式通道最新 Release'}</div>
          <div style={{ ...valueStyle, fontFamily: 'var(--font-mono)' }}>{latest?.displayVersion || latest?.normalizedVersion || '尚未检查'}</div>
          <div style={hintStyle}>{latest?.publishedAt ? `发布于 ${formatTime(latest.publishedAt)}` : '来源固定为 Metapi 官方 GitHub 仓库。'}</div>
        </div>
        <div style={panelStyle}>
          <div style={labelStyle}>运行时能力</div>
          <div style={{ marginBottom: 4 }}><span className={status?.supported ? 'badge badge-success' : 'badge badge-warning'}>{status?.supported ? '支持一键升级' : '暂不支持'}</span></div>
          {status?.reason ? <div style={hintStyle}>{status.reason}</div> : null}
        </div>
      </ResponsiveFormGrid>

      <ResponsiveFormGrid columns={3}>
        <label style={toggleStyle}>
          <span style={toggleCopyStyle}>
            <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--color-text-secondary)' }}>启用应用内升级</span>
            <span style={hintStyle}>允许下载并切换官方服务器 Release。</span>
          </span>
          <input type="checkbox" disabled={saving || working} checked={config.enabled} onChange={(event) => setConfig((previous) => ({ ...previous, enabled: event.target.checked }))} style={{ width: 16, height: 16, marginTop: 2, flexShrink: 0 }} />
        </label>
        <label style={toggleStyle}>
          <span style={toggleCopyStyle}>
            <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--color-text-secondary)' }}>后台检查</span>
            <span style={hintStyle}>定期检查所选通道并生成站内提醒，不自动安装。</span>
          </span>
          <input type="checkbox" disabled={saving || working} checked={config.autoCheck} onChange={(event) => setConfig((previous) => ({ ...previous, autoCheck: event.target.checked }))} style={{ width: 16, height: 16, marginTop: 2, flexShrink: 0 }} />
        </label>
        <div style={panelStyle}>
          <label htmlFor="update-channel" style={labelStyle}>更新通道</label>
          <ModernSelect
            id="update-channel"
            aria-label="更新通道"
            aria-describedby="update-channel-help"
            value={config.channel}
            onChange={(channel) => {
              if (channel === 'stable' || channel === 'development') setConfig((previous) => ({ ...previous, channel }));
            }}
            options={[
              { value: 'stable', label: '正式版（Stable）' },
              { value: 'development', label: '开发版（Development）' },
            ]}
            disabled={saving || working}
          />
          <div id="update-channel-help" style={hintStyle}>正式通道仅含正式版；开发通道包含最新开发版和正式版。保存后需点击安装才会切换。</div>
        </div>
      </ResponsiveFormGrid>

      <div style={panelStyle}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 8 }}>
          <div style={{ fontWeight: 600, fontSize: 13 }}>操作</div>
          <div style={actionsStyle}>
            <button type="button" className="btn btn-ghost" onClick={() => void checkNow()} disabled={checking || saving || configDirty}>{checking ? '检查中...' : '检查更新'}</button>
            <button type="button" className="btn btn-primary" onClick={() => latest?.normalizedVersion && void runTask('update', latest.normalizedVersion)} disabled={!canUpdate} title={updateState.reason}>{status?.updateAction === 'switch' ? '切回正式版' : '一键升级'}</button>
            <button type="button" className="btn btn-ghost" onClick={saveConfig} disabled={saving}>{saving ? '保存中...' : '保存设置'}</button>
          </div>
        </div>
        <div style={{ ...hintStyle, marginBottom: 8 }}>{configDirty ? '请先保存所选通道，再检查并安装对应版本。' : updateState.reason}</div>
        {status?.restartPending ? <div className="badge badge-warning">正在等待重启确认</div> : null}
      </div>

      <div style={panelStyle}>
        <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 8 }}>已安装版本</div>
        {installedVersions.length ? (
          <div style={{ display: 'grid', gap: 8 }}>
            {installedVersions.map((entry) => (
              <div key={entry.version} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', padding: 10, border: '1px solid var(--color-border-light)', borderRadius: 'var(--radius-sm)' }}>
                <div style={{ ...valueStyle, fontFamily: 'var(--font-mono)' }}>{entry.version}</div>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                  {entry.current ? <span className="badge badge-info">当前</span> : null}
                  {entry.switchBlockedReason && !entry.current ? <span style={hintStyle}>{entry.switchBlockedReason}</span> : null}
                  {entry.previous ? <span className="badge badge-muted">上一版本</span> : null}
                  {!entry.current ? <button type="button" className="btn btn-ghost" disabled={!canRollback || !!entry.switchBlockedReason} title={entry.switchBlockedReason || '切换到已安装版本'} onClick={() => void runTask('rollback', entry.version)}>回滚</button> : null}
                </div>
              </div>
            ))}
          </div>
        ) : <div style={hintStyle}>暂无可回滚版本。</div>}
      </div>

      <div style={panelStyle}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 8 }}>
          <div style={{ fontWeight: 600, fontSize: 13 }}>任务日志</div>
          <span className="badge badge-muted">{visibleTaskStatus ? taskLabel(visibleTaskStatus) : '暂无任务'}</span>
        </div>
        <div style={{ ...hintStyle, marginBottom: 8 }}>更新过程中连接可能暂时中断，恢复后可继续查看结果。</div>
        <div style={{ minHeight: 100, border: '1px solid var(--color-border-light)', borderRadius: 'var(--radius-sm)', background: 'var(--color-bg-card)', padding: 12 }}>
          {logs.length ? <pre style={{ margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-word', fontSize: 12, lineHeight: 1.6, color: 'var(--color-text-secondary)', fontFamily: 'var(--font-mono)' }}>{logs.join('\n')}</pre> : <div style={{ ...hintStyle, minHeight: 76, display: 'flex', alignItems: 'center' }}>开始操作后，这里会显示下载、校验、切换与健康检查阶段。</div>}
        </div>
        {status?.lastError ? <div style={{ ...hintStyle, color: 'var(--color-danger)', marginTop: 8 }}>最近错误：{status.lastError}</div> : null}
        {status?.lastFinishedTask?.finishedAt ? <div style={{ ...hintStyle, marginTop: 8 }}>最近完成：{formatTime(status.lastFinishedTask.finishedAt)}</div> : null}
      </div>
    </div>
  );
}
