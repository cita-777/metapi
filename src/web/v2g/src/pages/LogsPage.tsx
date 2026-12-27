import { protocolMarkers } from '../../../domain/proxyProtocolPresentation';
import { Badge } from '@/components/ui/primitives';
import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowDown, ArrowUp, Download } from 'lucide-react';
import { api, type InsightLog, type InsightLogQuery, type InsightLogsResponse } from '../../../api';
import { isAbortError } from '../../../components/useAsyncResource';
import { useDomainResource } from '@/app/domainResources';
import { Button } from '@/components/ui/button';
import { useSidebar } from '@/components/ui/sidebar';
import { toast } from '@/components/ui/toast';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { DateTimeRange } from '@/components/shared/DateTimeRange';
import { FacetFilter } from '@/components/shared/FacetFilter';
import { Feed } from '@/components/shared/Feed';
import { LedgerRow } from '@/components/shared/Ledger';
import { EmptyMessage, PageHeading, listStatus } from '@/components/shared/ManagementUi';
import { Money } from '@/components/shared/Money';
import { resolveConnectionLabel, resolveLogConnectionLabel, siteBeside } from '../../../domain/connectionLabel';
import {
  formatCompactNumber,
  formatDateTimeLocal,
  formatDurationMs,
  formatInteger,
  formatTimeLocal,
} from '../../../domain/displayFormat';
import { ResourceFeedback } from './management/ResourceFeedback';
import { useDownstreamKeys } from './management/resourceQueries';
import { DebugRecords } from './proxy-logs/DebugRecords';
import { LogDetail } from './proxy-logs/LogDetail';
import { LogPanel } from './proxy-logs/LogPanel';
import { deletedKeyLabel, failureOf, logLamp } from './proxy-logs/logPresentation';
import { LOG_VIEWS, logQuery, useLogFilters, type LogView } from './proxy-logs/useLogFilters';

const ACCESS = [
  { key: 'account', label: '账号接入' },
  { key: 'oauth', label: 'OAuth' },
  { key: 'unknown', label: '未知归属' },
] as const;

function LogRow({
  log,
  accounts,
  keyLabel,
  onOpen,
}: {
  log: InsightLog;
  accounts: Parameters<typeof resolveLogConnectionLabel>[1];
  keyLabel?: { label: string; translate: boolean };
  onOpen: () => void;
}) {
  const { isNarrow } = useSidebar();
  const connection = resolveLogConnectionLabel(log, accounts);
  const failure = failureOf(log);
  const lamp = logLamp(log);
  const markers = protocolMarkers(log.protocol);
  const modelName = log.modelRequested ?? '未知模型';
  const time = (
    <time title={formatDateTimeLocal(log.createdAt)} className="tabular-nums">{formatTimeLocal(log.createdAt)}</time>
  );
  return (
    <LedgerRow
      line={{
        name: modelName,
        title: markers.length > 0 ? (
          <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
            <span className="truncate" translate="no" title={modelName}>{modelName}</span>
            {markers.map((marker) => <Badge key={marker} variant="secondary">{marker}</Badge>)}
          </span>
        ) : undefined,
        avatar: <BrandAvatar model={log.modelRequested ?? 'unknown'} size={26} />,
        subtitle: (
          <span className="flex min-w-0 gap-2.5">
            {isNarrow && time}
            {failure && (
              <span
                className={
                  lamp === 'error'
                    ? 'shrink-0 font-medium text-[var(--cb-down)]'
                    : lamp === 'warn'
                      ? 'shrink-0 font-medium text-[var(--cb-warn)]'
                      : 'shrink-0'
                }
              >
                {failure.short}
              </span>
            )}
            <span
              translate={connection.translate ? undefined : 'no'}
              title={`${connection.label} ${siteBeside(connection.label, log.siteName)}`.trim()}
              className="truncate"
            >
              <span className="cb-muted">{connection.label}</span>{' '}
              <span className="ml-1">{siteBeside(connection.label, log.siteName)}</span>
            </span>
            {keyLabel && (
              <span
                translate={keyLabel.translate ? undefined : 'no'}
                title={keyLabel.label}
                className="max-w-40 shrink-0 truncate"
              >
                {keyLabel.label}
              </span>
            )}
          </span>
        ),
        cells: [
          !isNarrow && { id: 'time', className: 'cb-faint w-12 text-right', content: time },
          {
            id: 'latency',
            className: 'hidden w-16 text-right tabular-nums @2xl/paper:block',
            content: <span title="耗时">{formatDurationMs(log.latencyMs)}</span>,
          },
          {
            id: 'tokens',
            className: 'hidden w-36 justify-end gap-3 tabular-nums @3xl/paper:flex',
            content: (
              <span
                title={`输入 ${formatInteger(log.promptTokens)}，输出 ${formatInteger(log.completionTokens)} Token`}
                className="inline-flex gap-3"
              >
                <span className="inline-flex items-center gap-0.5">
                  <ArrowUp className="size-3 opacity-60" aria-hidden="true" />
                  {formatCompactNumber(log.promptTokens)}
                </span>
                <span className="inline-flex min-w-12 items-center justify-end gap-0.5">
                  <ArrowDown className="size-3 opacity-60" aria-hidden="true" />
                  {formatCompactNumber(log.completionTokens)}
                </span>
              </span>
            ),
          },
        ],
        // 没有成功的调用一般不计费，不显示 $0.00。
        value: (
          <span className="inline-block text-sm sm:min-w-24">
            {log.estimatedCost !== null && (log.estimatedCost > 0 || !failure) && <Money value={log.estimatedCost} />}
          </span>
        ),
        onOpen,
      }}
    />
  );
}

export default function LogsPage() {
  const { feed, filters, narrowed, set, clear, openDetail } = useLogFilters();
  const [exporting, setExporting] = useState(false);
  const exportController = useRef<AbortController | null>(null);
  useEffect(() => () => exportController.current?.abort(), []);
  const query: InsightLogQuery = {
    limit: feed.limit,
    offset: feed.offset,
    search: feed.q,
    ...logQuery(filters),
  };
  const resource = useDomainResource(['usage'], (signal) => api.getInsightLogs(query, { signal }), {
    resourceKey: JSON.stringify(query),
    pollIntervalMs: 30_000,
  });
  const directory = useDomainResource(['accounts', 'sites'], async (signal) => {
    const [accounts, sites] = await Promise.all([
      api.getManagementAccounts(false, { signal }),
      api.getManagementSites({ signal }),
    ]);
    return { accounts: accounts.accounts, sites };
  });
  const accounts = directory.data?.accounts;
  const keys = useDownstreamKeys().data ?? undefined;
  // 客户端名称由服务器给出，这里只去掉分类前缀。只有协议类的能用来筛选。
  const clients = useDomainResource(['usage'], async (signal) => {
    const { clientOptions } = await api.getProxyLogsMeta(undefined, { signal });
    return clientOptions
      .filter((item) => item.value.startsWith('family:'))
      .map((item) => ({
        key: item.value.slice('family:'.length),
        label: item.label.replace(/^协议 · /, ''),
        translate: false,
      }));
  }).data ?? [];
  // 密钥删除后日志还在，本页出现过的仍然可以选。
  const deletedKeys = keys
    ? [...new Set([Number(filters.keyId ?? 0), ...(resource.data?.items ?? []).map((log) => log.downstreamApiKeyId ?? 0)])]
        .filter((id) => id > 0 && !keys.some((key) => key.id === id))
    : [];
  // 只有“全部”的汇总带着每一段的数量，切到某一段后沿用。
  const { status: view, ...scope } = { ...filters, detail: null, q: feed.q };
  const scopeKey = JSON.stringify(scope);
  const counted = useRef<{ key: string; summary: InsightLogsResponse['summary'] }>(undefined);
  if (view === 'all' && resource.data) counted.current = { key: scopeKey, summary: resource.data.summary };
  const summary = counted.current?.key === scopeKey ? counted.current.summary : undefined;
  const counts: Partial<Record<LogView, number>> = summary
    ? {
        success: summary.successCount,
        failed: summary.failedCount,
        retried: summary.retriedCount,
        stopped: summary.clientAbortCount,
      }
    : {};
  const mixedAccess =
    !!accounts?.some((item) => item.oauthProvider) && accounts.some((item) => !item.oauthProvider);
  const exportRows = async () => {
    if (exportController.current) return;
    const controller = new AbortController();
    exportController.current = controller;
    setExporting(true);
    try {
      const result = await api.exportInsightLogs(query, { signal: controller.signal });
      const url = URL.createObjectURL(result.blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'metapi-usage.csv';
      link.click();
      URL.revokeObjectURL(url);
      toast.success(`已导出 ${result.count} 条日志`);
    } catch (error) {
      if (!controller.signal.aborted && !isAbortError(error))
        toast.error(error instanceof Error ? error : '导出失败');
    } finally {
      exportController.current = null;
      if (!controller.signal.aborted) setExporting(false);
    }
  };
  return (
    <div className="space-y-5">
      <PageHeading
        title="使用日志"
        count={resource.data?.total}
        action={
          <>
            <DebugRecords />
            {!!resource.data?.total && (
              <Button
                size="icon-sm"
                variant="ghost"
                title="导出当前结果，最多 31 天、10,000 条"
                aria-label="导出当前结果"
                disabled={exporting}
                onClick={() => void exportRows()}
              >
                <Download />
              </Button>
            )}
          </>
        }
      />
      <ResourceFeedback error={resource.error} retry={() => void resource.reload()} />
      {resource.data && (
        <LogPanel logs={resource.data.items} summary={resource.data.summary} onOpen={openDetail} />
      )}
      <Feed
        label="日志"
        feed={feed}
        rows={resource.data?.items}
        total={resource.data?.total}
        status={listStatus(resource)}
        dateOf={(log) => log.createdAt}
        views={{ label: '请求状态', value: view, onChange: (status) => set({ status: status === 'all' ? null : status }), items: LOG_VIEWS.map((item) => ({ ...item, count: counts[item.id] })) }}
        filters={
          <FacetFilter
            groups={[
              {
                id: 'key',
                label: '下游密钥',
                value: filters.keyId,
                onChange: (keyId) => set({ keyId }),
                items: [
                  ...(keys ?? []).map((key) => ({ key: String(key.id), label: key.name, translate: false })),
                  ...deletedKeys.map((id) => ({ key: String(id), label: deletedKeyLabel(id) })),
                ],
              },
              {
                id: 'site',
                label: '站点',
                value: filters.siteId,
                onChange: (siteId) => set({ siteId }),
                // 没有连接的站点可能还有以前的日志，排在后面。
                items: [...(directory.data?.sites ?? [])]
                  .sort((left, right) => Number(right.accountCount > 0) - Number(left.accountCount > 0))
                  .map((item) => ({ key: String(item.id), label: item.name, translate: false })),
              },
              {
                id: 'account',
                label: '连接',
                value: filters.accountId,
                onChange: (accountId) => set({ accountId }),
                items: (accounts ?? []).map((item) => ({ key: String(item.id), ...resolveConnectionLabel(item) })),
              },
              {
                id: 'client',
                label: '客户端',
                value: filters.client,
                onChange: (client) => set({ client }),
                items: clients,
              },
              {
                id: 'access',
                label: '接入方式',
                value: filters.access,
                onChange: (access) => set({ access }),
                items: mixedAccess ? [...ACCESS] : ACCESS.filter((item) => item.key === filters.access),
              },
            ]}
            controls={[
              {
                id: 'time',
                label: '时间',
                value:
                  filters.from || filters.to
                    ? [filters.from, filters.to].map((value) => value.replace('T', ' ')).join(' – ')
                    : null,
                onClear: () => set({ from: null, to: null }),
                control: (
                  <DateTimeRange
                    from={filters.from}
                    to={filters.to}
                    onFromChange={(from) => set({ from })}
                    onToChange={(to) => set({ to })}
                  />
                ),
              },
            ]}
          />
        }
        narrowed={narrowed}
        onClear={clear}
        empty={
          <EmptyMessage
            title="还没有调用记录"
            state="idle"
            action={
              <>
                <Button asChild>
                  <Link to="/playground">去操练场试一次</Link>
                </Button>
                <Button variant="secondary" asChild>
                  <Link to="/downstream-keys">查看下游密钥</Link>
                </Button>
              </>
            }
          />
        }
      >
        {(log) => {
          const key = log.downstreamApiKeyId
            ? keys?.find((item) => item.id === log.downstreamApiKeyId)
            : undefined;
          const keyLabel = key
            ? { label: key.name, translate: false }
            : log.downstreamApiKeyId && keys
              ? { label: deletedKeyLabel(log.downstreamApiKeyId), translate: true }
              : undefined;
          return (
            <LogRow
              log={log}
              accounts={accounts}
              keyLabel={keyLabel}
              onOpen={() => openDetail(log.id)}
            />
          );
        }}
      </Feed>
      {filters.detail && (
        <LogDetail
          id={Number(filters.detail)}
          accounts={accounts}
          keys={keys}
          clients={clients}
          onClose={() => openDetail(null)}
        />
      )}
    </div>
  );
}
