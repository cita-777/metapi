/**
 * Observability › Privacy masking: what masking did, request by request.
 *
 * The database keeps only metadata: the kind, the finder, the placeholder and a
 * hint (a key's prefix, a length) — never the value and never the request text.
 * A `warn` action sends the value as written, so a stored body would put real
 * secrets on disk; that is exactly what this module refuses to do.
 *
 * The page's left/right view (what the vendor received vs. the original) comes
 * from a bounded, process-local ring buffer: the last N request texts, dropped
 * on restart, nothing of them written down.
 */
import { desc, sql } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { insertAndGetById } from '../db/insertHelpers.js';
import { valueOf } from '../shared/redaction/index.js';
import type { Hit } from '../shared/redaction/index.js';

export const REDACTION_RECORD_RETENTION_DAYS = 30;
/** How many request texts the page can show side by side; memory only. */
export const RECENT_TEXT_LIMIT = 100;
const SENT_TEXT_MAX = 8 * 1024;

export interface RedactionRecordValue {
  /** The placeholder the value went as. */
  p: string;
  /** Its kind. */
  k: string;
  /** The finder: rule, yours, word, known. */
  b: string;
  /** A key's prefix or the first character. */
  h: string;
  /** Its length in characters. */
  l: number;
  /** The places the request had it. */
  n: number;
  /** '' masked, 'warn' sent as written, 'block' the request held back. */
  a: string;
}

export interface RedactionRecordInput {
  hits: Hit[];
  /** The text as it went upstream. Kept in memory only, never in the row. */
  sentText?: string | null;
  downstreamPath?: string | null;
  modelRequested?: string | null;
  modelActual?: string | null;
  siteId?: number | null;
  siteName?: string | null;
  agent?: string | null;
  clientKind?: string | null;
  blocked?: boolean;
}

type RecentText = { id: number; maskedText: string; restoredText: string };

/** The last few request texts, newest last. Cleared with the process. */
const recentTexts: RecentText[] = [];

export function forgetRecentTexts(): void {
  recentTexts.length = 0;
}

function rememberText(id: number, sentText: string): RecentText {
  const maskedText = trimSentText(sentText);
  const restoredText = restoreWithMemory(maskedText);
  const entry: RecentText = { id, maskedText, restoredText: restoredText ?? maskedText };
  recentTexts.push(entry);
  if (recentTexts.length > RECENT_TEXT_LIMIT) recentTexts.shift();
  return entry;
}

/**
 * One value per placeholder, counting its places. A value is identified by its
 * placeholder; nothing of the value itself is kept.
 */
export function summarizeHits(hits: readonly Hit[]): RedactionRecordValue[] {
  const byPlaceholder = new Map<string, RedactionRecordValue>();
  for (const hit of hits) {
    const existing = byPlaceholder.get(hit.placeholder);
    if (existing) {
      existing.n += 1;
      continue;
    }
    byPlaceholder.set(hit.placeholder, {
      p: hit.placeholder,
      k: hit.kind,
      b: hit.by,
      h: hit.head,
      l: hit.len,
      n: 1,
      a: hit.action ?? '',
    });
  }
  return [...byPlaceholder.values()];
}

/** Truncate the kept text without cutting a placeholder in half. */
function trimSentText(text: string): string {
  if (text.length <= SENT_TEXT_MAX) return text;
  const cut = text.slice(0, SENT_TEXT_MAX);
  const open = cut.lastIndexOf('{{');
  if (open > 0 && cut.indexOf('}}', open) < 0) return cut.slice(0, open);
  return cut;
}

/** Store one request's masking. Best-effort: never fails the proxy. */
export async function recordRedaction(input: RedactionRecordInput): Promise<void> {
  const values = summarizeHits(input.hits);
  if (values.length === 0) return;
  try {
    const row = await insertAndGetById<typeof schema.redactionRecords.$inferSelect>({
      table: schema.redactionRecords,
      idColumn: schema.redactionRecords.id,
      insertErrorMessage: 'failed to record masking',
      values: {
        downstreamPath: input.downstreamPath ?? null,
        modelRequested: input.modelRequested ?? null,
        modelActual: input.modelActual ?? null,
        siteId: input.siteId ?? null,
        siteName: input.siteName ?? null,
        agent: input.agent ?? null,
        clientKind: input.clientKind ?? null,
        masked: values.reduce((sum, v) => sum + v.n, 0),
        blocked: input.blocked === true,
        valuesJson: JSON.stringify(values),
      },
    });
    if (row?.id && input.sentText) rememberText(row.id, input.sentText);
  } catch (error) {
    console.warn('[redaction] failed to record masking', error);
  }
}

export interface RedactionRecordRow {
  id: number;
  createdAt: string | null;
  downstreamPath: string | null;
  modelRequested: string | null;
  siteName: string | null;
  agent: string | null;
  masked: number;
  blocked: boolean;
  values: RedactionRecordValue[];
  /** The text as the vendor got it, from memory only (null once the process forgets it). */
  maskedText: string | null;
  /** The same text with values put back from the running masker's memory. */
  restoredText: string | null;
}

function parseValues(raw: string | null): RedactionRecordValue[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((v): v is RedactionRecordValue => (
      !!v && typeof v === 'object'
      && typeof (v as RedactionRecordValue).p === 'string'
      && typeof (v as RedactionRecordValue).k === 'string'
    ));
  } catch {
    return [];
  }
}

/** Put each placeholder in `text` back to its value, where this process still has it. */
function restoreWithMemory(text: string | null): string | null {
  if (!text) return null;
  let out = text;
  for (const m of text.matchAll(/\{\{[A-Z][A-Z0-9_]*_[a-z2-7]{8}\}\}/g)) {
    const value = valueOf(m[0]);
    if (value !== undefined) out = out.split(m[0]).join(value);
  }
  return out;
}

export async function listRedactionRecords(limit = 50, offset = 0): Promise<RedactionRecordRow[]> {
  const rows = await db.select().from(schema.redactionRecords)
    .orderBy(desc(schema.redactionRecords.id))
    .limit(Math.max(1, Math.min(200, Math.trunc(limit))))
    .offset(Math.max(0, Math.trunc(offset)))
    .all();
  const byId = new Map(recentTexts.map((entry) => [entry.id, entry]));
  return rows.map((row) => {
    const recent = byId.get(row.id);
    return {
      id: row.id,
      createdAt: row.createdAt ?? null,
      downstreamPath: row.downstreamPath ?? null,
      modelRequested: row.modelRequested ?? null,
      siteName: row.siteName ?? null,
      agent: row.agent ?? null,
      masked: row.masked ?? 0,
      blocked: row.blocked === true,
      values: parseValues(row.valuesJson ?? null),
      maskedText: recent?.maskedText ?? null,
      restoredText: recent?.restoredText ?? null,
    };
  });
}

/** How many records the table holds, for server-driven pagination. */
export async function countRedactionRecords(): Promise<number> {
  const row = await db.select({ n: sql<number>`count(*)` }).from(schema.redactionRecords).get();
  return Number(row?.n ?? 0);
}

export interface RedactionSummary {
  days: number;
  requests: number;
  values: number;
  byKind: Array<{ kind: string; values: number; requests: number }>;
  byFinder: Array<{ by: string; values: number }>;
  bySite: Array<{ site: string; values: number; requests: number }>;
  blockedRequests: number;
}

/** The 7-day (or N-day) summary the Insights page shows. */
export async function redactionSummary(days = 7): Promise<RedactionSummary> {
  const span = Math.max(1, Math.min(90, Math.trunc(days)));
  const since = new Date(Date.now() - span * 24 * 60 * 60 * 1000).toISOString();
  // created_at is SQLite's `datetime('now')` text in UTC; compare as datetimes
  // so a space-separated value and an ISO bound never misorder.
  const rows = await db.select().from(schema.redactionRecords)
    .where(sql`datetime(${schema.redactionRecords.createdAt}) >= datetime(${since})`)
    .all();
  const byKind = new Map<string, { values: number; requests: number }>();
  const byFinder = new Map<string, number>();
  const bySite = new Map<string, { values: number; requests: number }>();
  let values = 0;
  let blockedRequests = 0;
  for (const row of rows) {
    if (row.blocked === true) blockedRequests += 1;
    const site = row.siteName || '—';
    const siteEntry = bySite.get(site) ?? { values: 0, requests: 0 };
    siteEntry.requests += 1;
    const kindSeen = new Set<string>();
    for (const v of parseValues(row.valuesJson ?? null)) {
      values += v.n;
      siteEntry.values += v.n;
      const kindEntry = byKind.get(v.k) ?? { values: 0, requests: 0 };
      kindEntry.values += v.n;
      if (!kindSeen.has(v.k)) {
        kindEntry.requests += 1;
        kindSeen.add(v.k);
      }
      byKind.set(v.k, kindEntry);
      byFinder.set(v.b, (byFinder.get(v.b) ?? 0) + v.n);
    }
    bySite.set(site, siteEntry);
  }
  return {
    days: span,
    requests: rows.length,
    values,
    byKind: [...byKind.entries()].map(([kind, v]) => ({ kind, ...v })).sort((a, b) => b.values - a.values),
    byFinder: [...byFinder.entries()].map(([by, v]) => ({ by, values: v })).sort((a, b) => b.values - a.values),
    bySite: [...bySite.entries()].map(([site, v]) => ({ site, ...v })).sort((a, b) => b.values - a.values),
    blockedRequests,
  };
}

/** Drop records past the retention window; returns how many went. */
export async function pruneRedactionRecords(days = REDACTION_RECORD_RETENTION_DAYS): Promise<number> {
  const span = Math.max(1, Math.min(3650, Math.trunc(days)));
  const before = new Date(Date.now() - span * 24 * 60 * 60 * 1000).toISOString();
  try {
    const result = await db.delete(schema.redactionRecords)
      .where(sql`datetime(${schema.redactionRecords.createdAt}) < datetime(${before})`)
      .run();
    return result.changes ?? 0;
  } catch (error) {
    console.warn('[redaction] failed to prune records', error);
    return 0;
  }
}

/** Does the page have anything to show? (N-day count, cheap.) */
export async function redactionRecordCount(days = REDACTION_RECORD_RETENTION_DAYS): Promise<number> {
  const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();
  const row = await db.select({ count: sql<number>`count(*)` })
    .from(schema.redactionRecords)
    .where(sql`datetime(${schema.redactionRecords.createdAt}) >= datetime(${since})`)
    .get();
  return Number(row?.count ?? 0);
}
