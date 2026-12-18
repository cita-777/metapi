import { useDeferredValue, useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Download, Copy } from 'lucide-react';
import { api, type InsightLogQuery } from '../../../api';
import { useDomainResource } from '@/app/domainResources';
import {
  Badge,
  Card,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/primitives';
import { Button } from '@/components/ui/button';
import { FilterBar } from '@/components/shared/FilterBar';
import { DateTimePicker } from '@/components/shared/DateTimeRange';
import { PageHeading, Stats, Choice, Editor, copyText } from '@/components/shared/ManagementUi';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { PaginationBar } from '@/components/shared/PaginationBar';
import { toast } from '@/components/ui/toast';
import { formatUsd, formatCompactUsd, formatCompactNumber, formatInteger, formatDurationMs, formatDateTimeLocal } from '../../../domain/displayFormat';
import { resolveConnectionLabel, resolveLogConnectionLabel } from '../../../domain/connectionLabel';
import { EnumLabel, LogStatusBadge } from '@/components/shared/EnumLabel';
import { ProxyDebugPanel } from './proxy-logs/ProxyDebugPanel';

function LogDetail({ id, onClose }: { id: number; onClose: () => void }) {
  const resource = useDomainResource(
    ['usage'],
    (signal) => api.getInsightLogDetail(id, { signal }),
    { resourceKey: id },
  );
  const detail = resource.data;
  return (
    <Editor title="请求详情" description={`#${id}`} onClose={onClose}>
      {resource.loading && <p role="status">正在读取详情…</p>}
      {resource.error && (
        <p role="alert" className="text-destructive">
          {resource.error.message}
        </p>
      )}
      {detail && (
        <>
          <div className="flex flex-wrap gap-2">
            <LogStatusBadge status={detail.status} terminationReason={detail.terminationReason} />
            <Badge variant="secondary"><EnumLabel kind="terminationReason" value={detail.terminationReason} /></Badge>
            <Badge variant="outline"><EnumLabel kind="accessType" value={detail.accessType} /></Badge>
          </div>
          {detail.errorMessage && (
            <p translate="no" className="break-words rounded-2xl bg-[var(--cb-down-soft)] p-3.5 text-sm">
              {detail.errorMessage}
            </p>
          )}
          {/* 无空格的长模型名、站点名在字段内断行，不撑出边框。 */}
          <dl className="grid grid-cols-2 gap-3 rounded-2xl border border-[var(--cb-line)] p-4 text-sm [&>dd]:break-words">
            <dt>请求 / 实际模型</dt>
            <dd>
              {detail.modelRequested ? <span translate="no">{detail.modelRequested}</span> : '未知'} /{' '}
              {detail.modelActual ? <span translate="no">{detail.modelActual}</span> : '未知'}
            </dd>
            <dt>输入 / 输出 / 总 Token</dt>
            <dd>
              {formatInteger(detail.promptTokens)} / {formatInteger(detail.completionTokens)} /{' '}
              {formatInteger(detail.totalTokens)}
            </dd>
            <dt>费用 / 用量来源</dt>
            <dd>
              {detail.estimatedCost === null ? '未知' : formatUsd(detail.estimatedCost)} /{' '}
              <EnumLabel kind="usageSource" value={detail.usageSource} />
            </dd>
            <dt>延迟 / 首字节</dt>
            <dd>
              {formatDurationMs(detail.latencyMs)} / {formatDurationMs(detail.firstByteLatencyMs)}
            </dd>
            <dt>路由 / 通道 / 账号</dt>
            <dd>
              {detail.routeId ?? '未知'} / {detail.channelId ?? '未知'} /{' '}
              {detail.accountId ?? '未知'}
            </dd>
            <dt>历史站点 / 接入</dt>
            <dd>
              {detail.siteName ? <span translate="no">{detail.siteName}</span> : '历史未采集'} / <EnumLabel kind="accessType" value={detail.accessType} />
            </dd>
            <dt>重试次数 / HTTP</dt>
            <dd>
              {detail.retryCount ?? '未知'} / {detail.httpStatus ?? '未知'}
            </dd>
          </dl>
          <p className="text-xs text-muted-foreground">
            日志未保存请求正文；重试将打开同模型的新会话。客户端断开不能区分主动停止与网络断开。
          </p>
          <div className="flex flex-wrap gap-2">
            <Button asChild size="sm" variant="secondary">
              <Link
                to={`/playground?model=${encodeURIComponent(detail.modelRequested ?? detail.modelActual ?? '')}&fromLog=${id}`}
              >
                在操练场重试
              </Link>
            </Button>
            <Button asChild size="sm" variant="secondary">
              <Link to={`/routes?model=${encodeURIComponent(detail.modelRequested ?? '')}`}>
                检查模型路由
              </Link>
            </Button>
            {detail.accountId && (
              <Button asChild size="sm" variant="secondary">
                <Link to={`/accounts?q=${detail.accountId}`}>查看连接</Link>
              </Button>
            )}
            <Button
              size="sm"
              variant="ghost"
              onClick={() => void copyText(JSON.stringify(detail, null, 2))}
            >
              <Copy />
              复制详情
            </Button>
          </div>
          <pre className="max-h-72 overflow-auto rounded-2xl border border-[var(--cb-line)] bg-[var(--cb-surface-2)] p-3.5 text-xs">
            {JSON.stringify(detail, null, 2)}
          </pre>
        </>
      )}
    </Editor>
  );
}

function downloadCsv(blob: Blob) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'metapi-usage.csv';
  link.click();
  URL.revokeObjectURL(url);
}

export default function LogsPage() {
  const [params] = useSearchParams();
  const [status, setStatus] = useState(params.get('status') ?? 'all');
  const [account, setAccount] = useState('all');
  const [site, setSite] = useState('all');
  const [access, setAccess] = useState('all');
  const [date, setDate] = useState('');
  const [search, setSearch] = useState(params.get('q') ?? '');
  const queryText = useDeferredValue(search);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [detail, setDetail] = useState<number | null>(() =>
    Number(params.get('detail')) > 0 ? Number(params.get('detail')) : null,
  );
  const [exporting, setExporting] = useState(false);
  const exportController = useRef<AbortController | null>(null);
  useEffect(() => () => exportController.current?.abort(), []);
  useEffect(() => setPage(1), [status, account, site, access, date, queryText, pageSize]);
  const dates = date
    ? {
        from: new Date(`${date}T00:00:00`).toISOString(),
        to: (() => {
          const end = new Date(`${date}T00:00:00`);
          end.setDate(end.getDate() + 1);
          return end.toISOString();
        })(),
      }
    : {};
  const query: InsightLogQuery = {
    limit: pageSize,
    offset: (page - 1) * pageSize,
    search: queryText,
    ...(status === 'stopped'
      ? { terminationReason: 'client_abort' }
      : {
          status:
            status === 'success' || status === 'failed' || status === 'retried' ? status : 'all',
        }),
    ...(account !== 'all' ? { accountId: Number(account) } : {}),
    ...(site !== 'all' ? { siteId: Number(site) } : {}),
    ...(access === 'account' || access === 'oauth' || access === 'unknown'
      ? { accessType: access }
      : {}),
    ...dates,
  };
  const resource = useDomainResource(['usage'], (signal) => api.getInsightLogs(query, { signal }), {
    resourceKey: JSON.stringify(query),
    pollIntervalMs: 30_000,
  });
  const filters = useDomainResource(['accounts', 'sites'], async (signal) => {
    const [accounts, sites] = await Promise.all([
      api.getManagementAccounts(false, { signal }),
      api.getManagementSites({ signal }),
    ]);
    return { accounts: accounts.accounts, sites };
  });
  const summary = resource.data?.summary;
  const exportRows = async () => {
    if (exportController.current) return;
    const controller = new AbortController();
    exportController.current = controller;
    setExporting(true);
    try {
      const result = await api.exportInsightLogs(query, { signal: controller.signal });
      downloadCsv(result.blob);
      toast.success(
        `已导出全部 ${result.count} 条筛选结果 · ${result.timezone} · ${result.from} — ${result.to}`,
      );
    } catch (error) {
      if (!controller.signal.aborted)
        toast.error(error instanceof Error ? error.message : '导出失败');
    } finally {
      exportController.current = null;
      if (!controller.signal.aborted) setExporting(false);
    }
  };
  return (
    <div className="space-y-5">
      <PageHeading
        title="使用日志"
        description="列表、汇总与导出共用筛选；计数单位为调用/尝试，旧记录的接入归属保持未知。"
        action={
          <Button
            size="sm"
            variant="secondary"
            disabled={exporting}
            onClick={() => void exportRows()}
          >
            <Download />
            导出当前结果
          </Button>
        }
      />
      <Stats
        items={[
          { label: '调用 / 尝试', value: summary?.totalCount ?? '—' },
          {
            label: '成功率',
            value: summary?.totalCount
              ? `${((summary.successCount / summary.totalCount) * 100).toFixed(1)}%`
              : '—',
            hint: `重试 ${formatInteger(summary?.retriedCount ?? 0)} · 客户端断开 ${formatInteger(summary?.clientAbortCount ?? 0)}`,
          },
          {
            label: 'Token 用量',
            value: summary?.tokenSamples ? formatCompactNumber(summary.totalTokens) : '未知',
            title: summary?.tokenSamples ? formatInteger(summary.totalTokens) : undefined,
            hint: `${formatInteger(summary?.tokenSamples ?? 0)} 条有效样本`,
          },
          {
            label: '消费 / 平均延迟',
            value: summary?.costSamples ? formatCompactUsd(summary.estimatedCost) : '未知',
            title: summary?.costSamples ? formatUsd(summary.estimatedCost, { exact: true }) : undefined,
            hint: `${formatDurationMs(summary?.averageLatencyMs)} · ${formatInteger(summary?.latencySamples ?? 0)} 条延迟样本`,
          },
        ]}
      />
      <FilterBar
          label="搜索日志"
          value={search}
          onValueChange={setSearch}
          placeholder="搜索模型、账号或错误…"
      >
        <Choice
          label="请求状态"
          value={status}
          onChange={setStatus}
          options={[
            { value: 'all', label: '全部状态' },
            { value: 'success', label: '成功' },
            { value: 'failed', label: '失败' },
            { value: 'retried', label: '重试尝试' },
            { value: 'stopped', label: '客户端断开' },
          ]}
        />
        <Choice
          label="接入类型"
          value={access}
          onChange={setAccess}
          options={[
            { value: 'all', label: '全部接入' },
            { value: 'account', label: '账号接入' },
            { value: 'oauth', label: 'OAuth' },
            { value: 'unknown', label: '未知归属' },
          ]}
        />
        <Choice
          label="日志连接"
          value={account}
          onChange={setAccount}
          options={[
            { value: 'all', label: '全部连接' },
            ...(filters.data?.accounts ?? []).map((item) => ({
              value: String(item.id),
              ...resolveConnectionLabel(item),
            })),
          ]}
        />
        <Choice
          label="日志站点"
          value={site}
          onChange={setSite}
          options={[
            { value: 'all', label: '全部历史站点' },
            ...(filters.data?.sites ?? []).map((item) => ({
              value: String(item.id),
              label: item.name,
              translate: false,
            })),
          ]}
        />
        <DateTimePicker label="日志日期" value={date} onChange={setDate} />
      </FilterBar>
      <p className="text-xs text-muted-foreground">
        CSV 导出最多 31 天、10,000 条；超出范围请按日期筛选后导出。
      </p>
      {resource.error && (
        <p role="alert" className="text-destructive">
          {resource.error.message}
          <Button variant="ghost" onClick={() => void resource.reload()}>
            重试
          </Button>
        </p>
      )}
      {resource.loading && <p role="status">正在读取日志…</p>}
      <Card className="overflow-x-auto">
        <Table className="[&_td]:px-3 [&_th]:px-3">
          <TableHeader>
            <TableRow>
              {[
                '模型 / 时间',
                '上游连接 / 站点',
                '结果',
                '耗时',
                '输入 / 输出',
                '消费',
                '详情',
              ].map((label) => (
                <TableHead key={label}>{label}</TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {(resource.data?.items ?? []).map((log) => (
              <TableRow key={log.id}>
                <TableCell>
                  <button onClick={() => setDetail(log.id)} className="max-w-full text-left">
                    {/* 长模型名单行截断，悬停看全文，不把结果、消费等列挤出可视区。 */}
                    <span className="flex max-w-52 items-center gap-2 xl:max-w-64">
                      <BrandAvatar model={log.modelRequested ?? 'unknown'} size={18} />
                      {log.modelRequested ? (
                        <span translate="no" title={log.modelRequested} className="truncate">
                          {log.modelRequested}
                        </span>
                      ) : (
                        '未知模型'
                      )}
                    </span>
                    <span className="text-xs text-muted-foreground">{formatDateTimeLocal(log.createdAt)}</span>
                  </button>
                </TableCell>
                <TableCell>
                  {(() => {
                    const identity = resolveLogConnectionLabel(log, filters.data?.accounts);
                    return (
                      <p title={identity.label} className="max-w-44 truncate xl:max-w-52">
                        <span translate={identity.translate ? undefined : 'no'}>{identity.label}</span>
                      </p>
                    );
                  })()}
                  {/* 只截断站点名，接入方式始终可见。 */}
                  <p className="flex max-w-44 items-center gap-1 overflow-hidden text-xs text-muted-foreground xl:max-w-52">
                    {log.siteName ? (
                      <span translate="no" title={log.siteName} className="min-w-0 truncate">
                        {log.siteName}
                      </span>
                    ) : (
                      <span className="min-w-0 truncate">历史未采集</span>
                    )}
                    <span className="shrink-0">
                      · <EnumLabel kind="accessType" value={log.accessType} />
                    </span>
                  </p>
                </TableCell>
                <TableCell>
                  <LogStatusBadge status={log.status} terminationReason={log.terminationReason} />
                </TableCell>
                <TableCell className="tabular-nums">{formatDurationMs(log.latencyMs)}</TableCell>
                <TableCell className="tabular-nums">
                  {formatInteger(log.promptTokens)} / {formatInteger(log.completionTokens)}
                </TableCell>
                <TableCell className="tabular-nums" title={formatUsd(log.estimatedCost, { exact: true })}>
                  {formatUsd(log.estimatedCost)}
                </TableCell>
                <TableCell>
                  <Button size="xs" variant="ghost" onClick={() => setDetail(log.id)}>
                    查看请求
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {!resource.loading && resource.data?.total === 0 && (
          <p className="p-8 text-center text-muted-foreground">当前筛选没有日志。</p>
        )}
      </Card>
      <PaginationBar
        page={page}
        pageCount={Math.max(1, Math.ceil((resource.data?.total ?? 0) / pageSize))}
        pageSize={pageSize}
        total={resource.data?.total ?? 0}
        pageSizeOptions={[25, 50, 100]}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
      />
      <ProxyDebugPanel />
      {detail !== null && <LogDetail id={detail} onClose={() => setDetail(null)} />}
    </div>
  );
}
