import { readAccounts } from '../../../api';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { getAuthSession, isCurrentAuthSession } from '../../../authSession';
import { Download, X } from 'lucide-react';
import { api, type InsightLog, type InsightLogQuery, type InsightLogsResponse } from '../../../api';
import { isAbortError } from '../../../components/useAsyncResource';
import { useDomainResource } from '@/app/domainResources';
import { Button } from '@/components/ui/button';
import { toast } from '@/components/ui/toast';
import { DateTimeRange, dateTimeRangeLabel } from '@/components/shared/DateTimeRange';
import { Drawers } from '@/components/shared/Drawers';
import { RefreshInterval } from '@/components/shared/RefreshInterval';
import { FacetFilter } from '@/components/shared/FacetFilter';
import { Feed } from '@/components/shared/Feed';
import { EmptyMessage, PageHeading, listStatus } from '@/components/shared/ManagementUi';
import { resolveConnectionLabel } from '../../../domain/connectionLabel';
import { formatDayLabel } from '../../../domain/displayFormat';
import { ResourceFeedback } from './management/ResourceFeedback';
import { useDownstreamKeys } from './management/resourceQueries';
import { settleAttempts } from './proxy-logs/attempts';
import { DebugRecords } from './proxy-logs/DebugRecords';
import { LogDetail } from './proxy-logs/LogDetail';
import { LogPanel } from './proxy-logs/LogPanel';
import { deletedKeyLabel } from './proxy-logs/logPresentation';
import { LogRow } from './proxy-logs/LogRow';
import { SpeedAxis } from './proxy-logs/SpeedLine';
import { timeScale } from './proxy-logs/timeScale';
import { LOG_VIEWS, logQuery, useLogFilters, type LogView } from './proxy-logs/useLogFilters';

const ACCESS = [
  { key: 'account', label: '账号接入' },
  { key: 'oauth', label: 'OAuth' },
  { key: 'unknown', label: '未知归属' },
] as const;

export default function LogsPage() {
  const [refreshSeconds, setRefreshSeconds] = useState(30);
  const { feed, filters, detail, openDetail, closeDetail } = useLogFilters();
  const { status: view, ...scope } = filters.values;
  const [exporting, setExporting] = useState(false);
  const exportController = useRef<AbortController | null>(null);
  const session = getAuthSession();
  const filter: InsightLogQuery = {
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    search: feed.q,
    ...logQuery(filters.values),
  };
  const key = JSON.stringify([session.generation, filter]);
  const { limit, offset } = feed;
  const resourceKey = JSON.stringify([key, limit, offset]);
  const lastRequest = useRef<{
    key: string;
    resourceKey: string;
    query: InsightLogQuery;
    snapshot?: InsightLogsResponse['snapshot'];
    retry?: boolean;
  }>(undefined);
  const resource = useDomainResource(['usage'], async (signal) => {
    // 翻页沿用最近成功的快照。同页只有点重试才复用上次请求的范围，刷新重新取数。
    const last = lastRequest.current;
    const snapshot = last?.key === key ? last.snapshot : undefined;
    let query = filter;
    if (last?.resourceKey !== resourceKey) query = snapshot ?? filter;
    else if (last.retry) query = last.query;
    const request = { key, resourceKey, query, snapshot };
    lastRequest.current = request;
    const page = await api.getInsightLogs({ ...query, limit, offset }, { signal });
    if (!signal.aborted && isCurrentAuthSession(session)) request.snapshot = page.snapshot;
    return page;
  }, {
    resourceKey,
    pollIntervalMs: refreshSeconds * 1000,
  });
  const retry = () => {
    if (lastRequest.current) lastRequest.current.retry = true;
    void resource.reload();
  };
  useEffect(() => () => exportController.current?.abort(), [key]);
  const directory = useDomainResource(['accounts', 'sites'], async (signal) => {
    const [accounts, sites] = await Promise.all([
      readAccounts(false, { signal }),
      api.listSites({ signal }),
    ]);
    return { accounts: accounts.accounts, sites };
  });
  const accounts = directory.data?.accounts;
  const keys = useDownstreamKeys().data ?? undefined;
  const clients = useDomainResource(['usage'], async (signal) =>
    (await api.getUsageLogClients({ signal })).map(item => ({ ...item, translate: false })),
  ).data ?? [];
  // 密钥删除后日志还在，本页出现过的仍然可以选。
  const deletedKeys = keys
    ? [...new Set([Number(scope.keyId ?? 0), ...(resource.data?.items ?? []).map((log) => log.downstreamApiKeyId ?? 0)])]
        .filter((id) => id > 0 && !keys.some((key) => key.id === id))
    : [];
  const statuses = resource.data?.statusCounts;
  const counts: Partial<Record<LogView, number>> = {
    success: statuses?.successCount,
    failed: statuses?.failedCount,
    retried: statuses?.retriedCount,
    stopped: statuses?.clientAbortCount,
  };
  // 整页共用一把尺，长短才能直接比。换条件重新读取时沿用上一次的，线不会跳。
  const lastLogs = useRef(resource.data?.items);
  if (resource.data) lastLogs.current = resource.data.items;
  const logs = lastLogs.current;
  const scale = useMemo(() => timeScale(logs ?? []), [logs]);
  // 密钥和客户端在同一请求内不变，其他条件可能只留下部分尝试，此时保留服务器的结果。
  const filtered = view !== 'all' || !!(scope.siteId || scope.accountId || scope.access || scope.from || scope.to || feed.q);
  const settled = useMemo(() => {
    const items = resource.data?.items ?? [];
    return filtered ? { logs: items, next: new Map<number, InsightLog>() } : settleAttempts(items);
  }, [resource.data, filtered]);
  const mixedAccess =
    !!accounts?.some((item) => item.oauthProvider) && accounts.some((item) => !item.oauthProvider);
  const exportRows = async () => {
    if (exportController.current) {
      exportController.current.abort();
      return;
    }
    if (!resource.data) return;
    const controller = new AbortController();
    exportController.current = controller;
    setExporting(true);
    try {
      const result = await api.exportInsightLogs(resource.data, { signal: controller.signal });
      if (controller.signal.aborted || !isCurrentAuthSession(session)) return;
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
      setExporting(false);
    }
  };
  return (
    <div className="space-y-5">
      <PageHeading
        title="使用日志"
        count={resource.data?.total}
        action={
          <>
            <RefreshInterval seconds={refreshSeconds} onChange={setRefreshSeconds} options={[2, 5, 10, 30]} />
            <DebugRecords />
            {(exporting || !!resource.data?.total) && (
              <Button
                size="icon-sm"
                variant="ghost"
                title={exporting ? '取消导出' : '导出当前结果，最多 31 天、10,000 条'}
                aria-label={exporting ? '取消导出' : '导出当前结果'}
                onClick={() => void exportRows()}
              >
                {exporting ? <X /> : <Download />}
              </Button>
            )}
          </>
        }
      />
      <ResourceFeedback error={resource.error} retry={retry} />
      {resource.data && (
        <LogPanel logs={settled.logs} summary={resource.data.summary} onOpen={openDetail} />
      )}
      <Feed
        label="日志"
        feed={feed}
        rows={resource.data ? settled.logs : undefined}
        total={resource.data?.total}
        status={listStatus(resource)}
        dateOf={(log) => log.createdAt}
        selectedId={detail ? Number(detail) : null}
        aside={<SpeedAxis scale={scale} />}
        views={{ label: '请求状态', value: view, onChange: filters.setter('status'), items: LOG_VIEWS.map((item) => ({ ...item, count: counts[item.id] })) }}
        filters={
          <FacetFilter
            groups={[
              {
                id: 'key',
                label: '下游密钥',
                value: scope.keyId,
                onChange: filters.setter('keyId'),
                items: [
                  ...(keys ?? []).map((key) => ({ key: String(key.id), label: key.name, translate: false })),
                  ...deletedKeys.map((id) => ({ key: String(id), label: deletedKeyLabel(id) })),
                ],
              },
              {
                id: 'site',
                label: '站点',
                value: scope.siteId,
                onChange: filters.setter('siteId'),
                // 没有连接的站点可能还有以前的日志，排在后面。
                items: [...(directory.data?.sites ?? [])]
                  .sort((left, right) => Number(right.accountCount > 0) - Number(left.accountCount > 0))
                  .map((item) => ({ key: String(item.id), label: item.name, translate: false })),
              },
              {
                id: 'account',
                label: '连接',
                value: scope.accountId,
                onChange: filters.setter('accountId'),
                items: (accounts ?? []).map((item) => ({ key: String(item.id), ...resolveConnectionLabel(item) })),
              },
              {
                id: 'client',
                label: '客户端',
                value: scope.client,
                onChange: filters.setter('client'),
                items: clients,
              },
              {
                id: 'access',
                label: '接入方式',
                value: scope.access,
                onChange: filters.setter('access'),
                items: mixedAccess ? [...ACCESS] : ACCESS.filter((item) => item.key === scope.access),
              },
            ]}
            controls={[
              {
                id: 'time',
                label: '时间',
                value: dateTimeRangeLabel(scope.from, scope.to),
                onClear: () => filters.set({ from: null, to: null }),
                control: (
                  <DateTimeRange
                    from={scope.from ?? ''}
                    to={scope.to ?? ''}
                    onFromChange={filters.setter('from')}
                    onToChange={filters.setter('to')}
                  />
                ),
              },
            ]}
          />
        }
        narrowed={filters.narrowed}
        onClear={filters.clear}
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
          const above = settled.logs[settled.logs.indexOf(log) - 1];
          const next = settled.next.get(log.id);
          return (
            <LogRow
              log={log}
              next={next}
              // 接手的那次就在上面一行，用一根线连起来。
              joined={!!next && next.id === above?.id && formatDayLabel(above.createdAt) === formatDayLabel(log.createdAt)}
              accounts={accounts}
              keyLabel={keyLabel}
              scale={scale}
              open={log.id === Number(detail)}
              onOpen={() => openDetail(log.id)}
            />
          );
        }}
      </Feed>
      <Drawers>
        {detail && (
          <LogDetail
            id={Number(detail)}
            rows={logs ?? []}
            filtered={filtered || !resource.data}
            accounts={accounts}
            keys={keys}
            clients={clients}
            onOpen={openDetail}
            onClose={closeDetail}
          />
        )}
      </Drawers>
    </div>
  );
}
