import { protocolFacts, protocolLabels, protocolMarkers } from '../../../../domain/proxyProtocolPresentation';
import { useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { Editor, FormSection } from '@/components/shared/ManagementUi';
import { FactList, RawRecord, SpecFigures } from '@/components/shared/Specs';
import { useDomainResource } from '@/app/domainResources';
import { formatMessage, useI18n } from '@/i18n';
import { api, type InsightLog } from '../../../../api';
import { resolveLogConnectionLabel } from '../../../../domain/connectionLabel';
import { formatDateTimeLocal, formatDurationMs, formatUsd } from '../../../../domain/displayFormat';
import { ResourceFeedback } from '../management/ResourceFeedback';
import { editConnectionPath } from '../management/siteSetup';
import type { ManagementDownstreamKey } from '../management/resourceQueries';
import { useAttempts } from './attempts';
import { cureOf, deletedKeyLabel, failureOf, logLamp } from './logPresentation';
import { RequestTrip } from './RequestTrip';
import { UsageBill } from './UsageBill';

const LINK = 'underline decoration-[var(--cb-line-2)] underline-offset-4 hover:decoration-current';

function retryMessage(last: InsightLog) {
  if (last.status === 'success') return '已换到 {0}，这次请求最后成功了';
  if (last.status === 'retried') return '已换到 {0}，后续结果未确认';
  return '已换到 {0}，最后还是失败了';
}

/** 一次调用的详情：先说结果，再画这次请求走过的路，最后是花了多少。原始记录收在最下面。 */
export function LogDetail({
  id,
  rows,
  filtered,
  accounts,
  keys,
  clients,
  onOpen,
  onClose,
}: {
  id: number;
  /** 当前页的原始日志。可以先显示单条记录，重试关系等服务端窗口核对。 */
  rows: readonly InsightLog[];
  /** 列表可能缺少同一请求的其他尝试，不能据此关联。 */
  filtered: boolean;
  accounts: Parameters<typeof resolveLogConnectionLabel>[1];
  /** 现有的下游密钥，还没读到时为 undefined。 */
  keys: readonly ManagementDownstreamKey[] | undefined;
  clients: readonly { key: string; label: string }[];
  onOpen: (id: number) => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const resource = useDomainResource(['usage'], (signal) => api.getInsightLogDetail(id, { signal }), {
    resourceKey: id,
  });
  // 打开时把路画一遍；翻到下一条时直接换，不重画。
  const [opened] = useState(id);
  const flipped = useRef(false);
  if (id !== opened) flipped.current = true;
  // 从这次请求的另一次尝试点过来的，也已经读到过。
  const seen = useRef<readonly InsightLog[]>([]);
  const listed = rows.find((log) => log.id === id) ?? seen.current.find((log) => log.id === id);
  const detail = (resource.data?.id === id ? resource.data : null) ?? listed ?? null;
  const attempts = useAttempts(detail, rows, filtered);
  seen.current = attempts;
  const place = attempts.findIndex((log) => log.id === id);
  const next = place < 0 ? undefined : attempts[place + 1];
  const connection = next && resolveLogConnectionLabel(next, accounts);
  const last = attempts[attempts.length - 1];
  // 只有完整候选中确认有下一次尝试，才改写这条记录的结果。
  const settled = detail && next ? { ...detail, status: 'retried' } : detail;
  const lamp = settled ? logLamp(settled) : 'on';
  const failure = settled && failureOf(settled);
  const key = keys?.find((item) => item.id === detail?.downstreamApiKeyId);
  const client = detail?.clientFamily === 'generic' ? null : detail?.clientFamily;
  const model = detail?.modelRequested ?? detail?.modelActual ?? '';
  const cure = detail && lamp === 'error' ? cureOf(detail) : null;
  // 前面几次都找到了，才算得出一共等了多久。
  const whole = attempts.length > 1 && !attempts[0].retryCount && attempts.reduce((sum, log) => sum + (log.latencyMs ?? 0), 0);
  return (
    <Editor
      title={detail ? model || '未知模型' : '请求详情'}
      description={detail ? formatDateTimeLocal(detail.createdAt) : undefined}
      avatar={model && <BrandAvatar model={model} size={36} />}
      onClose={onClose}
      footer={
        detail && model && (
          <>
            <Button asChild variant={cure === 'retry' ? 'default' : 'secondary'}>
              <Link to={`/playground?model=${encodeURIComponent(model)}&fromLog=${id}`}>在操练场重试</Link>
            </Button>
            <Button asChild variant={cure === 'route' ? 'default' : 'secondary'}>
              <Link to={`/routes?model=${encodeURIComponent(model)}`}>检查路由</Link>
            </Button>
            {cure === 'connection' && (
              <Button asChild>
                <Link to={editConnectionPath(detail.accountId!)}>检查连接</Link>
              </Button>
            )}
          </>
        )
      }
    >
      <ResourceFeedback loading={resource.loading && !detail} error={resource.error} retry={() => void resource.reload()} />
      {detail && (
        <>
          {failure && (
            <div className="cb-trip-text">
              <span aria-hidden="true" data-state={lamp} className="cb-lamp cb-trip-lamp" />
              <p className="text-2xl leading-8 font-semibold tracking-[-0.03em]">{failure.short}</p>
              <p translate="no" className="cb-muted mt-1 text-sm leading-relaxed text-pretty">
                {connection
                  ? formatMessage(retryMessage(last), { 0: connection.translate ? t(connection.label) : connection.label }, t)
                  : t(failure.hint)}
              </p>
            </div>
          )}
          {(!failure || detail.latencyMs !== null || detail.estimatedCost !== null) && (
            <div className="cb-trip-text">
              <SpecFigures
                items={[
                  { label: '耗时', value: (!failure || detail.latencyMs !== null) && formatDurationMs(detail.latencyMs) },
                  {
                    label: '费用',
                    value: detail.estimatedCost !== null && formatUsd(detail.estimatedCost),
                    title: formatUsd(detail.estimatedCost, { exact: true }),
                  },
                ]}
              />
              {!failure && whole && <p className="cb-muted mt-3 text-xs tabular-nums">{`连同前面失败的，一共等了 ${formatDurationMs(whole)}`}</p>}
            </div>
          )}
          <RequestTrip
            log={detail}
            attempts={attempts}
            accounts={accounts}
            onOpen={onOpen}
            drawn={!flipped.current}
            asker={
              key ? (
                <Link to={`/downstream-keys?edit=${key.id}`} translate="no" className={LINK}>{key.name}</Link>
              ) : !detail.downstreamApiKeyId ? (
                '全局访问令牌'
              ) : keys ? (
                deletedKeyLabel(detail.downstreamApiKeyId)
              ) : (
                `#${detail.downstreamApiKeyId}`
              )
            }
            client={client && <span translate="no">{clients.find((item) => item.key === client)?.label ?? client}</span>}
          />
          <div className="cb-trip-text space-y-7">
            <UsageBill log={detail} />
            {detail.protocol && (
              <FormSection
                title="协议"
                summary={protocolMarkers(detail.protocol)}
                plain={<span translate="no">{protocolLabels[detail.protocol.downstreamProtocol]}</span>}
              >
                <FactList items={protocolFacts(detail.protocol)} />
              </FormSection>
            )}
            <FormSection title="原始记录">
              <RawRecord name="原始记录" value={detail} />
            </FormSection>
          </div>
        </>
      )}
    </Editor>
  );
}
