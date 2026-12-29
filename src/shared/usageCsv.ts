import type { UsageLog } from './adminDataContract.js';

export function wallClockFormatter(timezone: string, { includeOffset = false } = {}) {
  const formatter = new Intl.DateTimeFormat('en-CA', {
    timeZone: timezone, year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
    timeZoneName: includeOffset ? 'longOffset' : undefined,
  });
  return (value: Date) => {
    const parts = Object.fromEntries(formatter.formatToParts(value).map(({ type, value }) => [type, value]));
    const date = [parts.year, parts.month, parts.day].join('-');
    const time = [parts.hour, parts.minute, parts.second].join(':');
    // 回拨日同一时分秒可能有两个偏移，必须逐行取日志发生时的偏移。
    const offset = parts.timeZoneName?.replace('GMT', '') || '+00:00';
    return includeOffset ? date + 'T' + time + offset : date + ' ' + time;
  };
}

const csvFields = [
  'id',
  'createdAt',
  'modelRequested',
  'modelActual',
  'status',
  'terminationReason',
  'accessType',
  'accountId',
  'siteId',
  'siteName',
  'latencyMs',
  'promptTokens',
  'completionTokens',
  'totalTokens',
  'estimatedCost',
  'usageSource',
] as const;
const protocolCsvFields = [
  'downstreamProtocol', 'upstreamProtocol', 'upstreamEndpoint', 'downstreamTransport',
  'upstreamTransport', 'converted', 'dispatchCount', 'retryReasons', 'streamEndReason',
] as const;
function csvCell(value: unknown): string {
  const text = String(value ?? '').replace(/^[\t\r\n ]*[=+@-]/, "'$&");
  return `"${text.replaceAll('"', '""')}"`;
}

export function usageCsvRow(log: UsageLog, createdAt: string) {
  const formatted = log.estimatedCost?.toFixed(6);
  const fields = {
    ...log, createdAt,
    // 旧记录可能比当前的六位美元精度更细，不能逐行舍入后丢掉可累计的小额费用。
    estimatedCost: Number(formatted) === log.estimatedCost ? formatted : log.estimatedCost,
  };
  const values = [
    ...csvFields.map(field => fields[field]),
    ...protocolCsvFields.map(field => log.protocol?.[field]),
  ];
  return `${values.map(csvCell).join(',')}\r\n`;
}

export const usageCsvHeader = `\ufeff${[...csvFields, ...protocolCsvFields].join(',')}\r\n`;
