/**
 * Observability › Privacy masking: what masking did, request by request.
 *
 * Every record holds only hints — a kind, a finder, a placeholder and the
 * length of a value — never the value itself. The "as sent" text shows what the
 * vendor received; the "restored" view puts values back from the running
 * masker's memory, where they are still kept.
 */
import { useEffect, useRef, useState } from 'react';
import { api } from '../api.js';
import { tr } from '../i18n.js';
import PaginationControls from '../components/PaginationControls.js';
import { usePersistedPageSize } from '../components/usePersistedPageSize.js';
import { formatDateTimeLocal } from './helpers/checkinLogTime.js';

type RecordValue = {
  p: string;
  k: string;
  b: string;
  h: string;
  l: number;
  n: number;
  a: string;
};

type RedactionRecord = {
  id: number;
  createdAt: string | null;
  downstreamPath: string | null;
  modelRequested: string | null;
  siteName: string | null;
  agent: string | null;
  clientKind: string | null;
  masked: number;
  blocked: boolean;
  values: RecordValue[];
  maskedText: string | null;
  restoredText: string | null;
};

type Summary = {
  days: number;
  requests: number;
  values: number;
  blockedRequests: number;
  byKind: Array<{ kind: string; values: number; requests: number }>;
  byFinder: Array<{ by: string; values: number }>;
  bySite: Array<{ site: string; values: number; requests: number }>;
};

const cardStyle: React.CSSProperties = {
  background: 'var(--color-surface, #fff)',
  border: '1px solid var(--color-border, #e5e7eb)',
  borderRadius: 12,
};

const paneLabelStyle: React.CSSProperties = {
  fontSize: 12,
  fontWeight: 600,
  marginBottom: 6,
};

const paneStyle: React.CSSProperties = {
  whiteSpace: 'pre-wrap',
  wordBreak: 'break-all',
  fontSize: 12,
  margin: 0,
  padding: 10,
  borderRadius: 8,
  minHeight: 56,
  maxHeight: 260,
  overflow: 'auto',
  background: 'var(--color-bg-subtle, rgba(0,0,0,0.04))',
  border: '1px solid var(--color-border, #e5e7eb)',
};

const PLACEHOLDER_RE = /\{\{[A-Z][A-Z0-9_]*_[a-z2-7]{8}\}\}/g;

type Span = { start: number; end: number };

/** The placeholder spans in the masked text — the values the vendor saw replaced. */
function placeholderSpans(text: string): Span[] {
  return Array.from(text.matchAll(PLACEHOLDER_RE), (m) => ({
    start: m.index ?? 0,
    end: (m.index ?? 0) + m[0].length,
  }));
}

/**
 * The original-value spans in the restored text.
 *
 * The two texts differ only by the values swapped for placeholders, so walking
 * the literal text between placeholders in both strings recovers each value's
 * position without ever learning the value from the database.
 */
function originalSpans(masked: string, restored: string): Span[] {
  const marks = [...masked.matchAll(PLACEHOLDER_RE)];
  if (marks.length === 0) return [];
  const spans: Span[] = [];
  let maskedCursor = 0;
  let restoredCursor = 0;
  for (let i = 0; i < marks.length; i += 1) {
    const mark = marks[i];
    const start = mark.index ?? 0;
    const end = start + mark[0].length;
    const before = masked.slice(maskedCursor, start);
    const found = before ? restored.indexOf(before, restoredCursor) : restoredCursor;
    if (found < 0) return spans;
    const valueStart = found + before.length;
    const nextStart = i + 1 < marks.length ? (marks[i + 1].index ?? masked.length) : masked.length;
    const after = masked.slice(end, nextStart);
    const nextFound = after ? restored.indexOf(after, valueStart) : restored.length;
    if (nextFound < 0) return spans;
    if (nextFound > valueStart) spans.push({ start: valueStart, end: nextFound });
    restoredCursor = nextFound;
    maskedCursor = end;
  }
  return spans;
}

function Highlighted({ text, spans }: { text: string; spans: Span[] }) {
  if (spans.length === 0) return <>{text}</>;
  const parts: React.ReactNode[] = [];
  let cursor = 0;
  spans.forEach((span, index) => {
    if (span.start > cursor) parts.push(text.slice(cursor, span.start));
    parts.push(
      <mark
        key={index}
        style={{ background: '#fde68a', color: 'inherit', borderRadius: 3, padding: '0 2px' }}
      >
        {text.slice(span.start, span.end)}
      </mark>,
    );
    cursor = span.end;
  });
  if (cursor < text.length) parts.push(text.slice(cursor));
  return <>{parts}</>;
}

export default function RedactionPage() {
  const [records, setRecords] = useState<RedactionRecord[]>([]);
  const [summary, setSummary] = useState<Summary | null>(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState('');
  const [expanded, setExpanded] = useState<number | null>(null);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = usePersistedPageSize('redactionRecords');

  const leftRef = useRef<HTMLPreElement | null>(null);
  const rightRef = useRef<HTMLPreElement | null>(null);
  const syncing = useRef(false);

  useEffect(() => {
    let alive = true;
    api.getRedactionSummary(7).then((stats) => {
      if (alive) setSummary(stats as Summary);
    }).catch((err) => {
      if (alive) setError(err instanceof Error ? err.message : String(err));
    });
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    let alive = true;
    setExpanded(null);
    api.getRedactionRecords(pageSize, (page - 1) * pageSize).then((list) => {
      if (!alive) return;
      const rows = Array.isArray(list?.records) ? list.records : [];
      setRecords(rows);
      const count = Number(list?.total);
      setTotal(Number.isFinite(count) ? count : rows.length);
    }).catch((err) => {
      if (alive) setError(err instanceof Error ? err.message : String(err));
    });
    return () => {
      alive = false;
    };
  }, [page, pageSize]);

  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  useEffect(() => {
    if (page > totalPages) setPage(totalPages);
  }, [page, totalPages]);

  const syncScroll = (from: 'left' | 'right') => {
    if (syncing.current) return;
    const source = from === 'left' ? leftRef.current : rightRef.current;
    const target = from === 'left' ? rightRef.current : leftRef.current;
    if (!source || !target) return;
    syncing.current = true;
    target.scrollTop = source.scrollTop;
    target.scrollLeft = source.scrollLeft;
    globalThis.setTimeout(() => {
      syncing.current = false;
    }, 0);
  };

  return (
    <div className="page animate-slide-up" style={{ padding: 24, display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div>
        <h1 style={{ fontSize: 22, margin: 0 }}>{tr('脱敏观测')}</h1>
        <p style={{ fontSize: 13, color: 'var(--color-text-muted)', marginTop: 6 }}>
          {tr('每个请求在离开网关前被换掉的值。只记录类型、长度和开头字符，原值不落盘。')}
        </p>
      </div>

      {error && <div style={{ color: 'var(--color-danger)', fontSize: 13 }}>{error}</div>}

      {summary && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 12 }}>
          <div style={{ ...cardStyle, padding: 16 }}>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>{tr('近 7 天请求')}</div>
            <div style={{ fontSize: 24, fontWeight: 700 }}>{summary.requests}</div>
          </div>
          <div style={{ ...cardStyle, padding: 16 }}>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>{tr('换掉的值')}</div>
            <div style={{ fontSize: 24, fontWeight: 700 }}>{summary.values}</div>
          </div>
          <div style={{ ...cardStyle, padding: 16 }}>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>{tr('拦截请求')}</div>
            <div style={{ fontSize: 24, fontWeight: 700 }}>{summary.blockedRequests}</div>
          </div>
          <div style={{ ...cardStyle, padding: 16 }}>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('按类型')}</div>
            {summary.byKind.slice(0, 6).map((entry) => (
              <div key={entry.kind} style={{ fontSize: 12, display: 'flex', justifyContent: 'space-between', gap: 12 }}>
                <span>{entry.kind}</span><span>{entry.values}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      <div style={{ ...cardStyle, padding: 16 }}>
        <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 12 }}>{tr('逐请求记录')}</div>
        {records.length === 0 && (
          <div style={{ fontSize: 13, color: 'var(--color-text-muted)' }}>
            {total === 0
              ? tr('还没有脱敏记录。开启设置 → 隐私脱敏后，真实请求会出现在这里。')
              : tr('本页没有记录。')}
          </div>
        )}
        {records.map((record) => {
          const maskedSpans = record.maskedText ? placeholderSpans(record.maskedText) : [];
          const restoredSpans = record.maskedText && record.restoredText
            ? originalSpans(record.maskedText, record.restoredText)
            : [];
          return (
            <div key={record.id} style={{ borderTop: '1px solid var(--color-border, #eee)', padding: '12px 0' }}>
              <button
                type="button"
                style={{ background: 'transparent', border: 'none', cursor: 'pointer', textAlign: 'left', width: '100%', padding: 0, color: 'inherit', display: 'flex', flexWrap: 'wrap', alignItems: 'baseline', gap: '4px 14px' }}
                onClick={() => setExpanded(expanded === record.id ? null : record.id)}
              >
                <span style={{ fontSize: 13, color: 'var(--color-text-secondary)', fontVariantNumeric: 'tabular-nums' }}>{formatDateTimeLocal(record.createdAt)}</span>
                <span style={{ fontSize: 13, fontWeight: 600 }}>{record.downstreamPath || '—'}</span>
                <span style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>{record.modelRequested || ''}</span>
                <span style={{ marginLeft: 'auto', display: 'flex', gap: 10, alignItems: 'baseline' }}>
                  <span style={{ fontSize: 12, fontWeight: 600 }}>{record.masked} {tr('处')}</span>
                  {record.blocked && <span style={{ fontSize: 12, color: 'var(--color-danger)' }}>{tr('已拦截')}</span>}
                  <span style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>{expanded === record.id ? '▴' : '▾'}</span>
                </span>
              </button>
              {expanded === record.id && (
                <div style={{ marginTop: 12 }}>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 360px), 1fr))', gap: 12 }}>
                    <div>
                      <div style={paneLabelStyle}>{tr('厂商实际收到')}</div>
                      <pre ref={leftRef} onScroll={() => syncScroll('left')} style={paneStyle}>
                        {record.maskedText
                          ? <Highlighted text={record.maskedText} spans={maskedSpans} />
                          : '—'}
                      </pre>
                    </div>
                    <div>
                      <div style={paneLabelStyle}>{tr('你看到的内容（原值已从内存换回）')}</div>
                      <pre ref={rightRef} onScroll={() => syncScroll('right')} style={paneStyle}>
                        {record.restoredText
                          ? <Highlighted text={record.restoredText} spans={restoredSpans} />
                          : '—'}
                      </pre>
                    </div>
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 10 }}>
                    {record.values.map((v) => (
                      <span key={v.p} style={{ fontSize: 11, padding: '2px 6px', borderRadius: 999, border: '1px solid var(--color-border, #ccc)' }}>
                        {v.k} · {v.b} · {v.h}{'…'} · {v.l} · ×{v.n}{v.a ? ` · ${v.a}` : ''}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>

      {total > 0 && (
        <PaginationControls
          page={page}
          totalPages={totalPages}
          onPageChange={(next) => {
            setPage((current) => {
              const resolved = typeof next === 'function' ? next(current) : next;
              return Math.max(1, Math.min(totalPages, resolved));
            });
          }}
          totalItems={total}
          pageSize={pageSize}
          pageSizeOptions={[10, 20, 50]}
          onPageSizeChange={(next) => {
            setPageSize(next);
            setPage(1);
          }}
        />
      )}
    </div>
  );
}
