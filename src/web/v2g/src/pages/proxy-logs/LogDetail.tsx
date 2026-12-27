import { protocolFacts } from '../../../../domain/proxyProtocolPresentation';
import { Link } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { EnumLabel } from '@/components/shared/EnumLabel';
import { ErrorText } from '@/components/shared/ErrorText';
import { LampStatus } from '@/components/shared/Lamps';
import { Editor, FormSection } from '@/components/shared/ManagementUi';
import { FactList, RawRecord, SpecTiles } from '@/components/shared/Specs';
import { useDomainResource } from '@/app/domainResources';
import { cn } from '@/lib/utils';
import { parseProxyLogMetadata } from '../../../../../shared/proxyLogMeta.js';
import { api } from '../../../../api';
import { resolveLogConnectionLabel, siteBeside } from '../../../../domain/connectionLabel';
import { formatDateTimeLocal, formatDurationMs, formatInteger, formatUsd } from '../../../../domain/displayFormat';
import { ResourceFeedback } from '../management/ResourceFeedback';
import type { ManagementDownstreamKey } from '../management/resourceQueries';
import { billingOf, deletedKeyLabel, failureOf, logLamp } from './logPresentation';
import { editConnectionPath } from '../management/siteSetup';

/** 一项费用：用量、单价和小计。 */
function CostLine({ tokens, price, cost }: { tokens: number; price: number; cost: number }) {
  return (
    <>
      <span className="cb-muted mr-3 font-normal">
        {formatInteger(tokens)} × {formatUsd(price, { exact: true })}/M
      </span>
      {formatUsd(cost, { exact: true })}
    </>
  );
}

/** 一次调用的详情：先说为什么失败、怎么处理，再列数值，原始记录收在最后。 */
export function LogDetail({
  id,
  accounts,
  keys,
  clients,
  onClose,
}: {
  id: number;
  accounts: Parameters<typeof resolveLogConnectionLabel>[1];
  /** 现有的下游密钥，还没读到时为 undefined。 */
  keys: readonly ManagementDownstreamKey[] | undefined;
  clients: readonly { key: string; label: string }[];
  onClose: () => void;
}) {
  const resource = useDomainResource(['usage'], (signal) => api.getInsightLogDetail(id, { signal }), {
    resourceKey: id,
  });
  const detail = resource.data;
  const connection = detail && resolveLogConnectionLabel(detail, accounts);
  const failure = detail && failureOf(detail);
  const lamp = detail ? logLamp(detail) : 'on';
  // 说明里带着接口路径、用量来源等内部标记，成功的请求也有；只把真正的错误当错误显示。
  const meta = parseProxyLogMetadata(detail?.errorMessage ?? '');
  const paths = [...new Set([meta.downstreamPath, meta.upstreamPath])].filter(Boolean);
  const key = keys?.find((item) => item.id === detail?.downstreamApiKeyId);
  const billing = detail && billingOf(detail);
  const client = detail?.clientFamily === 'generic' ? null : detail?.clientFamily;
  const model = detail?.modelRequested ?? detail?.modelActual ?? '';
  return (
    <Editor
      title={detail ? model || '未知模型' : '请求详情'}
      description={detail ? formatDateTimeLocal(detail.createdAt) : undefined}
      avatar={model && <BrandAvatar model={model} size={36} />}
      onClose={onClose}
      footer={
        detail && model && (
          <>
            <Button asChild variant="secondary">
              <Link to={`/playground?model=${encodeURIComponent(model)}&fromLog=${id}`}>在操练场重试</Link>
            </Button>
            <Button asChild variant={failure ? 'default' : 'secondary'}>
              <Link to={`/routes?model=${encodeURIComponent(model)}`}>检查路由</Link>
            </Button>
          </>
        )
      }
    >
      <ResourceFeedback loading={resource.loading} error={resource.error} retry={() => void resource.reload()} />
      {detail && (
        <>
          {failure && (
            <div
              className={cn(
                'grid gap-1.5 rounded-[18px] px-4 py-3.5 text-sm leading-relaxed',
                lamp === 'error' ? 'bg-[var(--cb-down-soft)]' : lamp === 'warn' ? 'bg-[var(--cb-warn-soft)]' : 'bg-[var(--cb-well)]',
              )}
            >
              <p className="flex items-center font-semibold">
                <LampStatus state={lamp}>
                  {failure.short}
                  {lamp === 'warn' && '，已换其他通道重试'}
                </LampStatus>
              </p>
              {failure.hint && <p>{failure.hint}</p>}
              {meta.messageText && (
                <p className="cb-muted text-xs leading-relaxed break-words">
                  <ErrorText error={meta.messageText} status={detail.httpStatus} expandable />
                </p>
              )}
            </div>
          )}
          <SpecTiles
            items={[
              { label: '耗时', value: formatDurationMs(detail.latencyMs) },
              { label: '首字', value: detail.firstByteLatencyMs === null ? '' : formatDurationMs(detail.firstByteLatencyMs) },
              {
                label: '费用',
                // 手机上格子窄，小额费用位数多，字号小一点才放得下。
                value: detail.estimatedCost !== null && <span className="max-sm:text-sm">{formatUsd(detail.estimatedCost)}</span>,
                title: formatUsd(detail.estimatedCost, { exact: true }),
              },
            ]}
          />
          <FactList
            items={[
              ...protocolFacts(detail.protocol),
              {
                label: '连接',
                value: connection && (
                  <>
                    {detail.accountId ? (
                      <Link
                        to={editConnectionPath(detail.accountId)}
                        translate={connection.translate ? undefined : 'no'}
                        className="underline decoration-[var(--cb-line-2)] underline-offset-4 hover:decoration-current"
                      >
                        {connection.label}
                      </Link>
                    ) : (
                      <span translate={connection.translate ? undefined : 'no'}>{connection.label}</span>
                    )}
                    <span translate="no" className="cb-faint ml-2 font-normal">
                      {siteBeside(connection.label, detail.siteName)}
                    </span>
                  </>
                ),
              },
              {
                label: '接入方式',
                value: detail.accessType !== 'unknown' && <EnumLabel kind="accessType" value={detail.accessType} />,
              },
              {
                label: '下游密钥',
                value: key ? (
                  <Link
                    to={`/downstream-keys?edit=${key.id}`}
                    translate="no"
                    className="underline decoration-[var(--cb-line-2)] underline-offset-4 hover:decoration-current"
                  >
                    {key.name}
                  </Link>
                ) : (
                  !!detail.downstreamApiKeyId &&
                  (keys ? deletedKeyLabel(detail.downstreamApiKeyId) : `#${detail.downstreamApiKeyId}`)
                ),
              },
              {
                label: '客户端',
                value: client && <span translate="no">{clients.find((item) => item.key === client)?.label ?? client}</span>,
              },
              {
                label: '实际模型',
                value: detail.modelActual && detail.modelActual !== model && <span translate="no">{detail.modelActual}</span>,
              },
              {
                label: '输入 / 输出',
                value: `${formatInteger(detail.promptTokens)} / ${formatInteger(detail.completionTokens)} Token`,
              },
              {
                label: '总 Token',
                // 等于输入加输出时不重复写。
                value:
                  detail.totalTokens !== null &&
                  detail.totalTokens !== (detail.promptTokens ?? 0) + (detail.completionTokens ?? 0) &&
                  formatInteger(detail.totalTokens),
              },
              { label: '缓存读取', value: !!billing?.usage.cacheReadTokens && `${formatInteger(billing.usage.cacheReadTokens)} Token` },
              { label: '缓存写入', value: !!billing?.usage.cacheCreationTokens && `${formatInteger(billing.usage.cacheCreationTokens)} Token` },
              { label: '响应方式', value: detail.isStream !== null && (detail.isStream ? '流式' : '非流式') },
              {
                label: '计费依据',
                value: detail.usageSource && detail.usageSource !== 'unknown' && (
                  <EnumLabel kind="usageSource" value={detail.usageSource} />
                ),
              },
              {
                label: '接口',
                value: paths.length > 0 && (
                  <span translate="no">
                    {paths.map((path) => (
                      <span key={path} className="block break-all">{path}</span>
                    ))}
                  </span>
                ),
              },
              { label: 'HTTP 状态', value: failure && (detail.httpStatus ?? '未知') },
              { label: '换通道次数', value: detail.retryCount },
            ]}
          />
          {billing && (
            <FormSection title="计费明细">
              <FactList
                items={[
                  {
                    label: '输入',
                    value: (
                      <CostLine
                        tokens={billing.usage.billablePromptTokens}
                        price={billing.breakdown.inputPerMillion}
                        cost={billing.breakdown.inputCost}
                      />
                    ),
                  },
                  {
                    label: '输出',
                    value: (
                      <CostLine
                        tokens={billing.usage.completionTokens}
                        price={billing.breakdown.outputPerMillion}
                        cost={billing.breakdown.outputCost}
                      />
                    ),
                  },
                  {
                    label: '缓存读取',
                    value: billing.usage.cacheReadTokens > 0 && (
                      <CostLine
                        tokens={billing.usage.cacheReadTokens}
                        price={billing.breakdown.cacheReadPerMillion}
                        cost={billing.breakdown.cacheReadCost}
                      />
                    ),
                  },
                  {
                    label: '缓存写入',
                    value: billing.usage.cacheCreationTokens > 0 && (
                      <CostLine
                        tokens={billing.usage.cacheCreationTokens}
                        price={billing.breakdown.cacheCreationPerMillion}
                        cost={billing.breakdown.cacheCreationCost}
                      />
                    ),
                  },
                  { label: '分组倍率', value: String(billing.pricing.groupRatio) },
                  { label: '合计', value: formatUsd(billing.breakdown.totalCost, { exact: true }) },
                ]}
              />
            </FormSection>
          )}
          <FormSection title="原始记录">
            <RawRecord name="原始记录" value={detail} />
          </FormSection>
        </>
      )}
    </Editor>
  );
}
