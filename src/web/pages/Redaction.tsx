/**
 * Observability › Privacy masking: what masking did, request by request.
 *
 * Every record holds only hints — a kind, a finder, a placeholder and the
 * length of a value — never the value itself. The "as sent" text shows what the
 * vendor received; the "restored" view puts values back from the running
 * masker's memory, where they are still kept.
 */
import { useEffect, useState } from 'react';
import { api } from '../api.js';
import { tr } from '../i18n.js';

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

export default function RedactionPage() {
  const [records, setRecords] = useState<RedactionRecord[]>([]);
  const [summary, setSummary] = useState<Summary | null>(null);
  const [error, setError] = useState('');
  const [expanded, setExpanded] = useState<number | null>(null);

  useEffect(() => {
    let alive = true;
    Promise.all([
      api.getRedactionRecords(100),
      api.getRedactionSummary(7),
    ]).then(([list, stats]) => {
      if (!alive) return;
      setRecords(Array.isArray(list?.records) ? list.records : []);
      setSummary(stats as Summary);
    }).catch((err) => {
      if (alive) setError(err instanceof Error ? err.message : String(err));
    });
    return () => {
      alive = false;
    };
  }, []);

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
          <div style={{ fontSize: 13, color: 'var(--color-text-muted)' }}>{tr('还没有脱敏记录。开启设置 → 隐私脱敏后，真实请求会出现在这里。')}</div>
        )}
        {records.map((record) => (
          <div key={record.id} style={{ borderTop: '1px solid var(--color-border, #eee)', padding: '12px 0' }}>
            <button
              type="button"
              style={{ background: 'transparent', border: 'none', cursor: 'pointer', textAlign: 'left', width: '100%', padding: 0, color: 'inherit', display: 'flex', flexWrap: 'wrap', alignItems: 'baseline', gap: '4px 14px' }}
              onClick={() => setExpanded(expanded === record.id ? null : record.id)}
            >
              <span style={{ fontSize: 12, color: 'var(--color-text-muted)', fontVariantNumeric: 'tabular-nums' }}>{record.createdAt}</span>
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
                    <pre style={paneStyle}>{record.maskedText || '—'}</pre>
                  </div>
                  <div>
                    <div style={paneLabelStyle}>{tr('你看到的内容（原值已从内存换回）')}</div>
                    <pre style={paneStyle}>{record.restoredText || '—'}</pre>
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
        ))}
      </div>
    </div>
  );
}
