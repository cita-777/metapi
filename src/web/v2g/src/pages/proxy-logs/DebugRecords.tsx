import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Bug } from 'lucide-react';
import { useDomainResource } from '@/app/domainResources';
import { useOperationsAction, useRuntimeSettings } from '@/pages/operations/useOperations';
import { Button } from '@/components/ui/button';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { CopyButton } from '@/components/shared/CopyButton';
import { Drawers } from '@/components/shared/Drawers';
import { LampStatus } from '@/components/shared/Lamps';
import { LedgerRow } from '@/components/shared/Ledger';
import { Editor, EmptyMessage, FormSection } from '@/components/shared/ManagementUi';
import { FactList, RawRecord } from '@/components/shared/Specs';
import { api, type ProxyDebugTraceListItem } from '../../../../api';
import { formatDateTimeLocal, formatDateTimeMinuteLocal } from '../../../../domain/displayFormat';
import { ResourceFeedback } from '../management/ResourceFeedback';

function TraceDetail({ id, onClose }: { id: number; onClose: () => void }) {
  const resource = useDomainResource(['usage'], (signal) => api.getProxyDebugTraceDetail(id, { signal }), {
    resourceKey: id,
  });
  const detail = resource.data;
  const model = detail?.trace.requestedModel ?? '';
  return (
    <Editor
      title={detail ? model || '未知模型' : '调试记录'}
      description={detail?.trace.createdAt ? formatDateTimeLocal(detail.trace.createdAt) : undefined}
      avatar={model && <BrandAvatar model={model} size={36} />}
      onClose={onClose}
      footer={
        detail && (
          <CopyButton size="default" variant="secondary" value={JSON.stringify(detail, null, 2)}>
            复制全部
          </CopyButton>
        )
      }
    >
      <ResourceFeedback loading={resource.loading} error={resource.error} retry={() => void resource.reload()} />
      {detail && (
        <>
          <FactList
            items={[
              { label: '接口', value: <span translate="no">{detail.trace.downstreamPath}</span> },
              { label: '客户端', value: detail.trace.clientKind && <span translate="no">{detail.trace.clientKind}</span> },
              { label: 'HTTP 状态', value: detail.trace.finalHttpStatus },
            ]}
          />
          <FormSection title="请求与响应" defaultOpen>
            <RawRecord name="请求与响应" value={detail.trace} />
          </FormSection>
          {detail.attempts.map((attempt) => (
            <FormSection
              key={attempt.id}
              title={`第 ${attempt.attemptIndex + 1} 次尝试${attempt.responseStatus ? `，HTTP ${attempt.responseStatus}` : ''}`}
            >
              <RawRecord name={`第 ${attempt.attemptIndex + 1} 次尝试`} value={attempt} />
            </FormSection>
          ))}
        </>
      )}
    </Editor>
  );
}

function TraceRow({ trace, onOpen }: { trace: ProxyDebugTraceListItem; onOpen: () => void }) {
  return (
    <LedgerRow
      line={{
        name: trace.requestedModel || '未知模型',
        avatar: <BrandAvatar model={trace.requestedModel || 'unknown'} size={26} />,
        subtitle: (
          <span className="flex min-w-0 gap-2.5">
            {!trace.finalStatus && <span className="shrink-0">进行中</span>}
            {trace.finalStatus === 'failed' && (
              <span className="shrink-0 font-medium text-[var(--cb-down)]">失败</span>
            )}
            <span translate="no" className="truncate">
              <span className="cb-muted">{trace.downstreamPath}</span>
              {trace.clientKind && <span className="ml-2">{trace.clientKind}</span>}
            </span>
          </span>
        ),
        cells: [
          {
            id: 'time',
            className: 'cb-faint',
            content: (
              <time title={formatDateTimeLocal(trace.createdAt)} className="tabular-nums">
                {formatDateTimeMinuteLocal(trace.createdAt)}
              </time>
            ),
          },
        ],
        onOpen,
      }}
    />
  );
}

/** 在系统设置里打开代理调试后才出现；关闭后，已有的记录仍可查看。 */
export function DebugRecords() {
  const [open, setOpen] = useState(false);
  const [selected, setSelected] = useState<number | null>(null);
  const settings = useRuntimeSettings();
  const recording = settings.data?.proxyDebugTraceEnabled === true;
  const traces = useDomainResource(
    ['usage', 'settings'],
    (signal) => api.getProxyDebugTraces({ limit: 200 }, { signal }),
    { enabled: settings.data !== null, pollIntervalMs: recording ? 10_000 : undefined },
  );
  const action = useOperationsAction();
  const rows = traces.data?.items ?? [];
  if (!recording && rows.length === 0) return null;
  return (
    <>
      <Button size="sm" variant="ghost" onClick={() => setOpen(true)}>
        {recording ? <LampStatus state="error">调试记录</LampStatus> : <><Bug />调试记录</>}
      </Button>
      <Drawers>
        {open && (
          <Editor
            title="调试记录"
            description={recording ? '正在记录每次调用' : undefined}
            onClose={() => setOpen(false)}
            footer={
              <>
                <Button variant="secondary" asChild>
                  <Link to="/settings#debug">调试设置</Link>
                </Button>
                {recording && (
                  <Button
                    disabled={action.busy}
                    onClick={() =>
                      void action.run(
                        (options) => api.updateOperationsSettings({ proxyDebugTraceEnabled: false }, options),
                        ['settings', 'usage'],
                        '已停止记录',
                      )
                    }
                  >
                    停止记录
                  </Button>
                )}
              </>
            }
          >
            <ResourceFeedback error={traces.error ?? action.error} retry={() => void traces.reload()} />
            {traces.data && rows.length === 0 && <EmptyMessage title="还没有记录" state="idle" />}
            <ul aria-label="调试记录" className="-mx-3">
              {rows.map((trace) => (
                <li key={trace.id} className="cb-line min-w-0">
                  <TraceRow trace={trace} onOpen={() => setSelected(trace.id)} />
                </li>
              ))}
            </ul>
          </Editor>
        )}
      </Drawers>
      <Drawers>{selected !== null && <TraceDetail id={selected} onClose={() => setSelected(null)} />}</Drawers>
    </>
  );
}
