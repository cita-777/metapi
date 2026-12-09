import { formatDateTimeLocal } from '../../../../domain/displayFormat';
import { useState } from 'react';
import { api, type RuntimeSettingsPayload } from '../../../../api';
import type { RuntimeSettingsView } from '../../../../domain/operationsContracts';
import { useDomainResource } from '@/app/domainResources';
import { useOperationsAction } from '@/pages/operations/useOperations';
import { Button } from '@/components/ui/button';
import { Input, Switch } from '@/components/ui/controls';
import { Badge } from '@/components/ui/primitives';
import { Editor, copyText } from '@/components/shared/ManagementUi';
import { PaginationBar } from '@/components/shared/PaginationBar';

const captureFields = [
  ['proxyDebugTraceEnabled', '启用代理调试'],
  ['proxyDebugCaptureHeaders', '记录请求头'],
  ['proxyDebugCaptureBodies', '记录请求与响应正文'],
  ['proxyDebugCaptureStreamChunks', '记录流式分块'],
] as const;
const targetFields = [
  ['proxyDebugTargetSessionId', '仅指定会话'],
  ['proxyDebugTargetClientKind', '仅指定客户端'],
  ['proxyDebugTargetModel', '仅指定模型'],
] as const;
type Draft = Pick<
  RuntimeSettingsView,
  | (typeof captureFields)[number][0]
  | (typeof targetFields)[number][0]
  | 'proxyDebugRetentionHours'
  | 'proxyDebugMaxBodyBytes'
>;
function draftOf(settings: RuntimeSettingsView): Draft {
  return {
    proxyDebugTraceEnabled: settings.proxyDebugTraceEnabled,
    proxyDebugCaptureHeaders: settings.proxyDebugCaptureHeaders,
    proxyDebugCaptureBodies: settings.proxyDebugCaptureBodies,
    proxyDebugCaptureStreamChunks: settings.proxyDebugCaptureStreamChunks,
    proxyDebugTargetSessionId: settings.proxyDebugTargetSessionId,
    proxyDebugTargetClientKind: settings.proxyDebugTargetClientKind,
    proxyDebugTargetModel: settings.proxyDebugTargetModel,
    proxyDebugRetentionHours: settings.proxyDebugRetentionHours,
    proxyDebugMaxBodyBytes: settings.proxyDebugMaxBodyBytes,
  };
}
function TraceDetail({ id, close }: { id: number; close: () => void }) {
  const resource = useDomainResource(
    ['usage'],
    (signal) => api.getProxyDebugTraceDetail(id, { signal }),
    { resourceKey: id },
  );
  return (
    <Editor
      title={`调试追踪 #${id}`}
      description="请求、路由决策、每次上游尝试与最终响应。正文可能因采集设置或大小限制而缺失。"
      onClose={close}
    >
      {resource.error && (
        <p role="alert" className="text-destructive">
          {resource.error.message}
        </p>
      )}
      {resource.loading && <p role="status">正在读取追踪…</p>}
      {resource.data && (
        <>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => void copyText(JSON.stringify(resource.data, null, 2))}
          >
            复制完整追踪
          </Button>
          <details open className="rounded-2xl border border-[var(--cb-line)] p-4">
            <summary className="cursor-pointer font-medium">请求与最终响应</summary>
            <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap break-all text-xs">
              {JSON.stringify(resource.data.trace, null, 2)}
            </pre>
          </details>
          {resource.data.attempts.map((attempt) => (
            <details key={attempt.id} className="rounded-2xl border border-[var(--cb-line)] p-4">
              <summary className="cursor-pointer text-sm">
                尝试 {attempt.attemptIndex + 1} · {attempt.endpoint} · HTTP{' '}
                {attempt.responseStatus ?? '未知'}
              </summary>
              <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap break-all text-xs">
                {JSON.stringify(attempt, null, 2)}
              </pre>
            </details>
          ))}
        </>
      )}
    </Editor>
  );
}

export function ProxyDebugPanel() {
  const [expanded, setExpanded] = useState(false);
  const [editing, setEditing] = useState<Draft | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const [page, setPage] = useState(1);
  const settings = useDomainResource(['settings'], (signal) =>
    api.getOperationsSettings({ signal }),
  );
  const traces = useDomainResource(
    ['usage', 'settings'],
    (signal) => api.getProxyDebugTraces({ limit: 200 }, { signal }),
    {
      enabled: expanded,
      pollIntervalMs: settings.data?.proxyDebugTraceEnabled ? 10_000 : undefined,
    },
  );
  const action = useOperationsAction();
  const save = async (patch: RuntimeSettingsPayload) => {
    await action.run(
      (options) => api.updateOperationsSettings(patch, options),
      ['settings', 'usage'],
      '代理调试设置已保存',
    );
    await settings.reload({ silent: true });
  };
  const rows = traces.data?.items ?? [];
  return (
    <section className="cb-pane space-y-3 p-4" aria-label="代理调试">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="mr-auto text-sm font-semibold">代理调试追踪</h2>
        <Badge variant="secondary">
          {settings.data?.proxyDebugTraceEnabled ? '已开启' : '未开启'}
        </Badge>
        <Button
          size="sm"
          variant="secondary"
          disabled={!settings.data || action.busy}
          onClick={() =>
            void save({ proxyDebugTraceEnabled: !settings.data?.proxyDebugTraceEnabled })
          }
        >
          {settings.data?.proxyDebugTraceEnabled ? '关闭调试' : '开启调试'}
        </Button>
        <Button
          size="sm"
          variant="secondary"
          disabled={!settings.data || action.busy}
          onClick={() => settings.data && setEditing(draftOf(settings.data))}
        >
          调试设置
        </Button>
        <Button
          size="sm"
          variant="ghost"
          aria-expanded={expanded}
          onClick={() => setExpanded(!expanded)}
        >
          {expanded ? '收起追踪' : '展开追踪'}
        </Button>
      </div>
      {(settings.error || traces.error || action.error) && (
        <p role="alert" className="text-sm text-destructive">
          {settings.error?.message ?? traces.error?.message ?? action.error}
        </p>
      )}
      {action.notice && (
        <p role="status" className="cb-muted text-xs">
          {action.notice}
        </p>
      )}
      {expanded && (
        <>
          <div className="flex items-center gap-2 text-xs">
            <p className="cb-faint mr-auto">
              最近最多 200 条追踪；每条可展开查看原始请求和尝试记录。
            </p>
            <Button
              size="xs"
              variant="ghost"
              disabled={traces.loading || traces.refreshing}
              onClick={() => void traces.reload()}
            >
              刷新追踪
            </Button>
          </div>
          {traces.loading && <p role="status">正在读取追踪…</p>}
          <div className="divide-y divide-[var(--cb-line)]">
            {rows.slice((page - 1) * 10, page * 10).map((trace) => (
              <button
                key={trace.id}
                onClick={() => setSelected(trace.id)}
                className="flex w-full flex-wrap items-center gap-3 py-3 text-left text-xs"
              >
                <span className="font-mono">#{trace.id}</span>
                <span className="min-w-32 flex-1">
                  {trace.requestedModel ? <span translate="no">{trace.requestedModel}</span> : '未知模型'}
                  <span className="cb-faint block">
                    <span translate="no">{trace.downstreamPath}</span> · {trace.clientKind ?? '未知客户端'}
                  </span>
                </span>
                <span>
                  {trace.finalStatus ?? '进行中'} · {trace.finalHttpStatus ?? '—'}
                </span>
                <span className="cb-faint">{formatDateTimeLocal(trace.createdAt)}</span>
              </button>
            ))}
          </div>
          {!traces.loading && !rows.length && (
            <p className="cb-faint py-4 text-center text-sm">暂无调试追踪。</p>
          )}
          <PaginationBar
            page={page}
            pageCount={Math.max(1, Math.ceil(rows.length / 10))}
            pageSize={10}
            total={rows.length}
            pageSizeOptions={[10]}
            onPageChange={setPage}
            onPageSizeChange={() => setPage(1)}
          />
        </>
      )}
      {editing && (
        <Editor
          title="代理调试设置"
          description="采集范围、记录内容和留存限制。开启正文采集会记录请求与响应内容。"
          onClose={() => setEditing(null)}
        >
          {captureFields.map(([key, label]) => (
            <label key={key} className="flex items-center justify-between gap-3 text-sm">
              {label}
              <Switch
                checked={editing[key]}
                onCheckedChange={(value) => setEditing({ ...editing, [key]: value })}
              />
            </label>
          ))}
          {targetFields.map(([key, label]) => (
            <label key={key} className="grid gap-1.5 text-sm">
              {label}
              <Input
                value={editing[key]}
                onChange={(event) => setEditing({ ...editing, [key]: event.target.value })}
                placeholder="留空表示全部"
              />
            </label>
          ))}
          <label className="grid gap-1.5 text-sm">
            留存小时数
            <Input
              type="number"
              min={1}
              value={editing.proxyDebugRetentionHours}
              onChange={(event) =>
                setEditing({ ...editing, proxyDebugRetentionHours: Number(event.target.value) })
              }
            />
          </label>
          <label className="grid gap-1.5 text-sm">
            单条正文上限（bytes）
            <Input
              type="number"
              min={1024}
              value={editing.proxyDebugMaxBodyBytes}
              onChange={(event) =>
                setEditing({ ...editing, proxyDebugMaxBodyBytes: Number(event.target.value) })
              }
            />
          </label>
          {action.error && (
            <p role="alert" className="text-destructive">
              {action.error}
            </p>
          )}
          <Button disabled={action.busy} onClick={() => void save(editing)}>
            保存调试设置
          </Button>
        </Editor>
      )}
      {selected !== null && <TraceDetail id={selected} close={() => setSelected(null)} />}
    </section>
  );
}
