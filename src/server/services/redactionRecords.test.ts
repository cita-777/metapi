import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { eq } from 'drizzle-orm';

type DbModule = typeof import('../db/index.js');
type RecordsModule = typeof import('./redactionRecords.js');

const KEY = 'sk-proj-abcdEFGH1234ijklMNOP5678qrst';

describe('redactionRecords', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let records: RecordsModule;
  let dataDir = '';

  beforeAll(async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'metapi-redaction-records-'));
    process.env.DATA_DIR = dataDir;
    await import('../db/migrate.js');
    const dbModule = await import('../db/index.js');
    records = await import('./redactionRecords.js');
    db = dbModule.db;
    schema = dbModule.schema;
  });

  beforeEach(async () => {
    await db.delete(schema.redactionRecords).run();
  });

  afterAll(async () => {
    const dbModule = await import('../db/index.js');
    await dbModule.closeDbConnections();
    delete process.env.DATA_DIR;
  });

  it('records hints and the masked text, never the value', async () => {
    await records.recordRedaction({
      hits: [
        { kind: 'API_KEY', by: 'rule', placeholder: '{{API_KEY_abcdefgh}}', action: '', head: 'sk-', len: KEY.length },
        { kind: 'API_KEY', by: 'rule', placeholder: '{{API_KEY_abcdefgh}}', action: '', head: 'sk-', len: KEY.length },
      ],
      sentText: 'key {{API_KEY_abcdefgh}}',
      downstreamPath: '/v1/chat/completions',
      modelRequested: 'gpt-4o-mini',
      siteId: 7,
      siteName: 'relay',
    });
    const rows = await db.select().from(schema.redactionRecords).all();
    expect(rows).toHaveLength(1);
    expect(rows[0]?.masked).toBe(2);
    expect(rows[0]?.valuesJson || '').toContain('API_KEY');
    expect(rows[0]?.valuesJson || '').not.toContain(KEY);
    // No request text column exists at all: a warn/allowed value cannot land in the DB.
    expect(Object.keys(rows[0] ?? {})).not.toContain('sentText');

    const list = await records.listRedactionRecords(10);
    expect(list[0]?.values[0]).toMatchObject({ k: 'API_KEY', n: 2, h: 'sk-', l: KEY.length });
    // The two-pane text lives in this process's memory only.
    expect(list[0]?.maskedText).toBe('key {{API_KEY_abcdefgh}}');
    expect(JSON.stringify(rows[0])).not.toContain(KEY);
  });

  it('summarizes the window by kind and site, and prunes old rows', async () => {
    await records.recordRedaction({
      hits: [{ kind: 'EMAIL', by: 'rule', placeholder: '{{EMAIL_abcdefgh}}', action: '', head: 'r', len: 18 }],
      sentText: 'mail {{EMAIL_abcdefgh}}',
      siteName: 'relay-a',
    });
    await records.recordRedaction({
      hits: [{ kind: 'PHONE', by: 'known', placeholder: '{{PHONE_abcdefgh}}', action: 'warn', head: '1', len: 11 }],
      blocked: true,
      siteName: 'relay-b',
    });
    const summary = await records.redactionSummary(7);
    expect(summary.requests).toBe(2);
    expect(summary.values).toBe(2);
    expect(summary.blockedRequests).toBe(1);
    expect(summary.byKind.map((k) => k.kind).sort()).toEqual(['EMAIL', 'PHONE']);
    expect(summary.byFinder.map((f) => f.by).sort()).toEqual(['known', 'rule']);
    expect(summary.bySite.map((s) => s.site).sort()).toEqual(['relay-a', 'relay-b']);

    const all = await db.select().from(schema.redactionRecords).all();
    await db.update(schema.redactionRecords)
      .set({ createdAt: '2000-01-01 00:00:00' })
      .where(eq(schema.redactionRecords.id, all[0]!.id))
      .run();
    expect((await records.redactionSummary(7)).requests).toBe(1);
    await records.pruneRedactionRecords(30);
    expect((await db.select().from(schema.redactionRecords).all())).toHaveLength(1);
  });

  it('keeps a warned value out of every stored column', async () => {
    await db.delete(schema.redactionRecords).run();
    const email = 'rina.k@fastmail.com';
    await records.recordRedaction({
      // A warn hit sends the value as written; sentText therefore still holds it.
      hits: [{ kind: 'EMAIL', by: 'rule', placeholder: '{{EMAIL_abcdefgh}}', action: 'warn', head: 'r', len: email.length }],
      sentText: `mail ${email} and key sk-proj-abcdEFGH1234ijklMNOP5678qrst`,
      downstreamPath: '/v1/chat/completions',
      siteName: 'relay',
    });
    const rows = await db.select().from(schema.redactionRecords).all();
    const stored = JSON.stringify(rows);
    expect(stored).not.toContain(email);
    expect(stored).not.toContain('sk-proj-');
    // the two-pane view is served from memory, not from the row
    const list = await records.listRedactionRecords(10);
    expect(list[0]?.maskedText).toBe(`mail ${email} and key sk-proj-abcdEFGH1234ijklMNOP5678qrst`);
  });

  it('pages newest first and counts the whole table', async () => {
    for (let i = 0; i < 3; i += 1) {
      await records.recordRedaction({
        hits: [{ kind: 'API_KEY', by: 'rule', placeholder: `{{API_KEY_${'a'.repeat(8)}}}`, action: '', head: 'sk-', len: 8 }],
        sentText: `key ${i}`,
      });
    }
    expect(await records.countRedactionRecords()).toBe(3);
    const first = await records.listRedactionRecords(2, 0);
    const second = await records.listRedactionRecords(2, 2);
    expect(first).toHaveLength(2);
    expect(second).toHaveLength(1);
    expect(first[0]!.id).toBeGreaterThan(first[1]!.id);
    expect(second[0]!.id).toBeLessThan(first[1]!.id);
  });
});

