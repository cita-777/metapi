import type { DashboardInsightResponse, DashboardInsightSample } from './routingInsights.js';

type Sample = DashboardInsightSample & { time: number };
type Row = Record<string, string | number>;
type Part = { id: string; label: string; value: number };
type Flow = {
  stages: readonly [string, string, string];
  paths: Array<{ path: readonly [string, string, string]; value: number }>;
  nodes: Array<{ key: string; name: string; stage: 0 | 1 | 2 }>;
  categories: string[];
};
const timeOf = (value: string | null) => value
  ? Date.parse(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(value) ? `${value.replace(' ', 'T')}Z` : value)
  : Number.NaN;
const finite = (value: number): number | null => Number.isFinite(value) ? value : null;

// 数值缺失显式使用 null，序列化往返后仍与真实的 0 区分。
function metrics<T extends Record<string, number>>(values: T): { [K in keyof T]: number | null } {
  return Object.fromEntries(Object.entries(values).map(([key, value]) => [key, finite(value)])) as { [K in keyof T]: number | null };
}
function knownSum(values: Array<number | null>): number {
  const known = values.filter((value): value is number => value !== null && Number.isFinite(value));
  return known.length ? known.reduce((sum, value) => sum + value, 0) : Number.NaN;
}
function average(values: Array<number | null>): number {
  const known = values.filter((value): value is number => value !== null && Number.isFinite(value));
  return known.length ? known.reduce((sum, value) => sum + value, 0) / known.length : Number.NaN;
}
function quantile(values: number[], fraction: number): number {
  if (!values.length) return Number.NaN;
  const ordered = [...values].sort((a, b) => a - b);
  return ordered[Math.max(0, Math.ceil(ordered.length * fraction) - 1)]!;
}
function group<T>(items: T[], keyOf: (item: T) => string): Map<string, T[]> {
  const map = new Map<string, T[]>();
  for (const item of items) {
    const key = keyOf(item);
    const rows = map.get(key) ?? [];
    rows.push(item);
    map.set(key, rows);
  }
  return map;
}
export function topInsightParts(parts: Part[]): Part[] {
  const ranked = parts
    .filter((part) => Number.isFinite(part.value) && part.value > 0)
    .sort((a, b) => b.value - a.value || a.id.localeCompare(b.id));
  if (ranked.length <= 5) return ranked;
  return [
    ...ranked.slice(0, 4),
    {
      id: 'other',
      label: '其他',
      value: ranked.slice(4).reduce((sum, part) => sum + part.value, 0),
    },
  ];
}
function flow(samples: Sample[], mode: 'outcome' | 'spend'): Flow {
  const tuples = samples.flatMap((row) => {
    const platform = row.platform ?? '历史平台未知';
    const vendor = row.vendor === 'unknown' ? '未知厂商' : row.vendor;
    const outcome =
      row.terminationReason === 'client_abort'
        ? '客户端断开'
        : row.status === 'success'
          ? '成功'
          : row.status === 'retried'
            ? '重试'
            : '失败';
    const labels: [string, string, string] =
      mode === 'outcome'
        ? [platform, vendor, outcome]
        : [
            vendor,
            platform,
            row.siteId === null ? '历史站点未知' : `${row.siteName} #${row.siteId}`,
          ];
    const value = mode === 'outcome' ? 1 : row.estimatedCost;
    return value !== null && value > 0 ? [{ labels, value }] : [];
  });
  const keep = ([0, 1, 2] as const).map(
    (stage) =>
      new Set(
        [...group(tuples, (entry) => entry.labels[stage])]
          .sort(
            (a, b) =>
              b[1].reduce((sum, entry) => sum + entry.value, 0) -
              a[1].reduce((sum, entry) => sum + entry.value, 0),
          )
          .slice(0, 5)
          .map(([label]) => label),
      ),
  );
  const paths = new Map<string, { path: [string, string, string]; value: number }>();
  const nodes = new Map<string, Flow['nodes'][number]>();
  for (const tuple of tuples) {
    const path = ([0, 1, 2] as const).map((stage) => {
      const name = keep[stage]!.has(tuple.labels[stage]) ? tuple.labels[stage] : '其他';
      const key = `${stage}:${name}`;
      nodes.set(key, { key, name, stage });
      return key;
    }) as [string, string, string];
    const key = JSON.stringify(path);
    const prior = paths.get(key);
    paths.set(key, { path, value: (prior?.value ?? 0) + tuple.value });
  }
  return {
    stages:
      mode === 'outcome'
        ? ['上游平台', '模型厂商', '请求结果']
        : ['模型厂商', '上游平台', '历史站点'],
    paths: [...paths.values()],
    nodes: [...nodes.values()],
    categories: [...nodes.keys()],
  };
}

export function aggregateRoutingInsights(insights: DashboardInsightResponse) {
  const now = Date.parse(insights.generatedAt);
  const recentStart = now - 24 * 3600000;
  const all = insights.samples.map((row) => ({ ...row, time: timeOf(row.createdAt) }));
  const recent = all.filter((row) => row.time >= recentStart && row.time < now);
  const previous = all.filter((row) => row.time < recentStart);
  const minute = recent.filter((row) => row.time >= now - 60_000);
  const dayFormatter = new Intl.DateTimeFormat('en-CA', {
    timeZone: insights.timezone, year: 'numeric', month: '2-digit', day: '2-digit',
  });
  const anchorDay = dayFormatter.format(now);
  const dayOf = (time: number) => dayFormatter.format(time);
  const naturalDay = all.filter((row) => dayOf(row.time) === anchorDay);
  const success = (rows: Sample[]) =>
    rows.length
      ? (rows.filter((row) => row.status === 'success').length / rows.length) * 100
      : Number.NaN;
  const measure = (rows: Sample[], key: 'estimatedCost' | 'totalTokens') =>
    rows.length
      ? knownSum(rows.map((row) => row[key]))
      : insights.coverage.complete
        ? 0
        : Number.NaN;
  const delta = (current: number, prior: number) =>
    insights.coverage.complete && Number.isFinite(current) && prior > 0
      ? (current - prior) / prior
      : undefined;
  const spend24h = measure(recent, 'estimatedCost');
  const tokens24h = measure(recent, 'totalTokens');
  const rate = success(recent);
  const latency = average(
    recent.filter((row) => row.status === 'success').map((row) => row.latencyMs),
  );
  const hourlyBucketsRaw = Array.from({ length: 24 }, (_, index) => {
    const start = recentStart + index * 3600000;
    const end = start + 3600000;
    const rows = recent.filter((row) => row.time >= start && row.time < end);
    const complete =
      insights.coverage.complete ||
      (insights.coverage.from !== null &&
        start >= timeOf(insights.coverage.from) &&
        end <= timeOf(insights.coverage.to));
    return {
      id: String(index),
      label: new Intl.DateTimeFormat('zh-CN', {
        timeZone: insights.timezone,
        hour: '2-digit',
        hour12: false,
      }).format(start),
      fullLabel: new Date(start).toISOString(),
      spend: rows.length
        ? knownSum(rows.map((row) => row.estimatedCost))
        : complete
          ? 0
          : Number.NaN,
      calls: rows.length || complete ? rows.length : Number.NaN,
      tokens: rows.length
        ? knownSum(rows.map((row) => row.totalTokens))
        : complete
          ? 0
          : Number.NaN,
      successRate: rows.length ? success(rows) : null,
      complete,
    };
  });
  const providerGroups = [
    ...group(recent, (row) => (row.vendor === 'unknown' ? '未知厂商' : row.vendor)),
  ].sort((a, b) => b[1].length - a[1].length);
  const trendGroups = [
    ...group(all, (row) => (row.vendor === 'unknown' ? '未知厂商' : row.vendor)),
  ].sort((a, b) => b[1].length - a[1].length);
  const primaryVendors = new Set(trendGroups.slice(0, 4).map(([name]) => name));
  const providerSeries = [...primaryVendors].map((label, index) => ({ key: `p${index}`, label }));
  if (trendGroups.length > primaryVendors.size)
    providerSeries.push({ key: 'other', label: '其他厂商' });
  const vendorKey = (row: Sample) => {
    const vendor = row.vendor === 'unknown' ? '未知厂商' : row.vendor;
    return primaryVendors.has(vendor) ? vendor : '其他厂商';
  };
  const trend = Array.from({ length: 48 }, (_, index) => {
    const start = now - (48 - index) * 3600000;
    const end = start + 3600000;
    const rows = all.filter((row) => row.time >= start && row.time < end);
    const complete =
      insights.coverage.complete ||
      (insights.coverage.from !== null &&
        start >= timeOf(insights.coverage.from) &&
        end <= timeOf(insights.coverage.to));
    const base = {
      time: new Intl.DateTimeFormat('zh-CN', {
        timeZone: insights.timezone,
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        hour12: false,
      }).format(start),
      fullTime: `${new Date(start).toISOString()} – ${new Date(end).toISOString()}`,
    };
    const calls: Row = { ...base };
    const spend: Row = { ...base };
    for (const series of providerSeries) {
      const matched = rows.filter((row) => vendorKey(row) === series.label);
      if (matched.length || complete) calls[series.key] = matched.length;
      const amount = matched.length
        ? knownSum(matched.map((row) => row.estimatedCost))
        : complete
          ? 0
          : Number.NaN;
      if (Number.isFinite(amount)) spend[series.key] = amount;
    }
    return { calls, spend };
  });
  const modelGroups = [
    ...group(recent, (row) => row.modelActual ?? row.modelRequested ?? '未知模型'),
  ];
  const modelRankRows = modelGroups.map(([model, rows]) => ({
    id: model,
    model,
    fullModel: model,
    spend: knownSum(rows.map((row) => row.estimatedCost)),
    calls: rows.length,
    tokensK: knownSum(rows.map((row) => row.totalTokens)) / 1000,
    successRate: success(rows),
    avgMs: average(rows.map((row) => row.latencyMs)),
  }));
  const platformTokenRows = [...group(recent, (row) => row.platform ?? '历史平台未知')].map(
    ([platform, rows]) => ({
      platform,
      inputK: knownSum(rows.map((row) => row.promptTokens)) / 1000,
      outputK: knownSum(rows.map((row) => row.completionTokens)) / 1000,
      totalCalls: rows.length,
      spend: knownSum(rows.map((row) => row.estimatedCost)),
    }),
  );
  const radarStats = providerSeries.map(({ key, label }) => {
    const rows = recent.filter((row) => vendorKey(row) === label);
    return {
      key,
      label,
      calls: rows.length,
      success: success(rows),
      latency: average(rows.map((row) => row.latencyMs)),
      tokens: knownSum(rows.map((row) => row.totalTokens)),
      efficiency:
        knownSum(rows.map((row) => row.totalTokens)) /
        knownSum(rows.map((row) => row.estimatedCost)),
    };
  });
  const max = (values: number[]) => Math.max(0, ...values.filter(Number.isFinite));
  const axes = [
    { axis: '成功率', score: (row: (typeof radarStats)[number]) => row.success },
    {
      axis: '响应速度',
      score: (row: (typeof radarStats)[number]) => Math.max(0, 100 - row.latency / 100),
    },
    {
      axis: '调用热度',
      score: (row: (typeof radarStats)[number]) =>
        (row.calls / max(radarStats.map((entry) => entry.calls))) * 100,
    },
    {
      axis: '吞吐规模',
      score: (row: (typeof radarStats)[number]) =>
        (row.tokens / max(radarStats.map((entry) => entry.tokens))) * 100,
    },
    {
      axis: '性价比',
      score: (row: (typeof radarStats)[number]) =>
        (row.efficiency / max(radarStats.map((entry) => entry.efficiency))) * 100,
    },
  ];
  const radarRows = axes.map(({ axis, score }) => {
    const row: Row = { axis };
    for (const stat of radarStats) {
      const value = score(stat);
      if (Number.isFinite(value)) row[stat.key] = value;
    }
    return row;
  });
  const hierarchy = (metric: 'estimatedCost' | 'calls') =>
    [...group(naturalDay, (row) => row.vendor)]
      .map(([vendor, rows]) => ({
        key: vendor,
        name: vendor === 'unknown' ? '未知厂商' : vendor,
        children: [
          ...group(rows, (row) => row.modelActual ?? row.modelRequested ?? '未知模型'),
        ].flatMap(([model, entries]) => {
          const value =
            metric === 'calls' ? entries.length : knownSum(entries.map((row) => row.estimatedCost));
          return Number.isFinite(value) && value > 0
            ? [{ key: `${vendor}:${model}`, name: model, value }]
            : [];
        }),
      }))
      .filter((row) => row.children.length);
  const okLatenciesRecent = recent.flatMap((row) =>
    row.status === 'success' && row.latencyMs !== null ? [row.latencyMs] : [],
  );
  const okLatenciesPrev = previous.flatMap((row) =>
    row.status === 'success' && row.latencyMs !== null ? [row.latencyMs] : [],
  );
  const recentComplete =
    insights.coverage.complete ||
    (insights.coverage.from !== null &&
      timeOf(insights.coverage.from) <= recentStart &&
      timeOf(insights.coverage.to) >= now);
  const minuteComplete =
    insights.coverage.complete ||
    (insights.coverage.from !== null &&
      timeOf(insights.coverage.from) <= now - 60_000 &&
      timeOf(insights.coverage.to) >= now);
  return {
    anchorDay,
    totals: metrics({
      recentCount: recent.length,
      calls24h: recent.length || recentComplete ? recent.length : Number.NaN,
      failed24h: recent.filter((row) => row.status === 'failed').length,
      spend24h, tokens24h, successRate24h: rate, latency,
      recentKnownSpend: knownSum(recent.map((row) => row.estimatedCost)),
      rpm: minute.length || minuteComplete ? minute.length : Number.NaN,
      tpm: minute.length ? knownSum(minute.map((row) => row.totalTokens)) : minuteComplete ? 0 : Number.NaN,
      allSpend: measure(all, 'estimatedCost'), allCalls: all.length,
      daySpend: measure(naturalDay, 'estimatedCost'), dayCalls: naturalDay.length,
    }),
    deltas: {
      spend: delta(spend24h, measure(previous, 'estimatedCost')),
      tokens: delta(tokens24h, measure(previous, 'totalTokens')),
      successRate: insights.coverage.complete && Number.isFinite(rate - success(previous)) ? rate - success(previous) : undefined,
    },
    accounts: Object.fromEntries([...group(recent, (row) => String(row.accountId))].map(([id, rows]) => [id, finite(average(rows.map((row) => row.latencyMs)))])),
    sites: Object.fromEntries([...group(recent, (row) => String(row.siteId))].map(([id, rows]) => [id, { calls: rows.length, latency: finite(average(rows.map((row) => row.latencyMs))) }])),
    recentFailures: recent.filter((row) => row.status === 'failed').sort((a, b) => b.time - a.time).slice(0, 6),
    hourlyBuckets: hourlyBucketsRaw.map((row) => ({ ...row, ...metrics({ spend: row.spend, tokens: row.tokens, calls: row.calls }) })),
    modelShareParts: topInsightParts(providerGroups.map(([label, rows]) => ({ id: label, label, value: rows.length }))),
    topModelParts: topInsightParts(modelGroups.map(([label, rows]) => ({ id: label, label, value: rows.length }))),
    providerSeries,
    spendRows: trend.map((row) => row.spend),
    callRows: trend.map((row) => row.calls),
    modelRankRows: modelRankRows.map(({ id, model, fullModel, ...values }) => ({ id, model, fullModel, ...metrics(values) })),
    platformTokenRows: platformTokenRows.map(({ platform, ...values }) => ({ platform, ...metrics(values) })),
    radarRows,
    alluvialFlows: { outcome: flow(recent, 'outcome'), spend: flow(recent, 'spend') },
    spendTree: hierarchy('estimatedCost'),
    callsTree: hierarchy('calls'),
    latency: {
      spectrum: spectrumBuckets(all, now - 48 * 3600000),
      okLatenciesRecent, okLatenciesPrev,
      timeoutCount: recent.filter((row) => row.terminationReason === 'timeout').length,
      p50Ms: finite(quantile(okLatenciesRecent, 0.5)),
      p95Ms: finite(quantile(okLatenciesRecent, 0.95)),
    },
  };
}
export type RoutingInsightAggregates = ReturnType<typeof aggregateRoutingInsights>;

// 与延迟光谱的 48 个小时桶、48 个对数延迟桶和 floor(q*n) 分位定义一致。
// 直方图保留成功请求的精确延迟，以维持动态分箱、比较分布和参考分位数。
export const INSIGHT_SPECTRUM_SCALE = { min: 120, max: 35_000, bins: 48 };
export function spectrumBuckets(rows: Sample[], start: number) {
  if (!rows.some((row) => row.latencyMs !== null)) return [];
  const groups: number[][] = Array.from({ length: 48 }, () => []);
  const errors = Array<number>(48).fill(0);
  for (const row of rows) {
    const bucket = Math.floor((row.time - start) / 3600000);
    if (bucket < 0 || bucket >= 48 || row.latencyMs === null) continue;
    groups[bucket].push(row.latencyMs);
    if (row.status !== 'success') errors[bucket]++;
  }
  const { min, max, bins } = INSIGHT_SPECTRUM_SCALE;
  return groups.map((latencies, index) => {
    const histogram = Array<number>(bins).fill(0);
    for (const latency of latencies) {
      const bin = Math.max(0, Math.min(bins - 1, Math.floor(Math.log(Math.max(latency, min) / min) / Math.log(max / min) * bins)));
      histogram[bin]++;
    }
    latencies.sort((a, b) => a - b);
    const at = (q: number) => latencies[Math.min(latencies.length - 1, Math.floor(q * latencies.length))] ?? 0;
    return { start: start + index * 3600000, count: latencies.length, errors: errors[index], histogram, p50: at(0.5), p95: at(0.95), p99: at(0.99), min: latencies[0] ?? 0, max: latencies.at(-1) ?? 0 };
  });
}
