/**
 * Settings → privacy masking: the one owner of reading and writing the
 * `redaction_settings` row, the in-memory copy the proxy reads, and the
 * "never mask this site" rule.
 */
import { eq } from 'drizzle-orm';
import { config } from '../config.js';
import { defaultRedactionSettings } from '../shared/redaction/index.js';
import type { RedactionSettings } from '../shared/redaction/index.js';
import {
  REDACTION_SETTING_KEY, normalizeRedactionSettings, redactionKinds, redactionKindName,
} from '../shared/redaction/settings.js';
import { db, schema } from '../db/index.js';
import { upsertSetting } from '../db/upsertSetting.js';

export { REDACTION_SETTING_KEY, normalizeRedactionSettings, redactionKinds, redactionKindName };

/** Read the settings row, falling back to the defaults when it is missing or broken. */
export async function loadRedactionSettings(): Promise<RedactionSettings> {
  const row = await db.select({ value: schema.settings.value })
    .from(schema.settings)
    .where(eq(schema.settings.key, REDACTION_SETTING_KEY))
    .get();
  if (!row) return defaultRedactionSettings();
  try {
    let parsed: unknown = JSON.parse(String(row.value ?? '{}'));
    if (typeof parsed === 'string') parsed = JSON.parse(parsed);
    return normalizeRedactionSettings(parsed);
  } catch {
    return defaultRedactionSettings();
  }
}

/** Validate, keep in memory for the proxy, and persist. */
export async function saveRedactionSettings(input: unknown): Promise<RedactionSettings> {
  const next = normalizeRedactionSettings(input);
  config.redaction = next;
  await upsertSetting(REDACTION_SETTING_KEY, next);
  return next;
}

/** Does anything ask for masking? (Cheap read on every proxy request.) */
export function redactionEnabled(): boolean {
  const s = config.redaction;
  return !!(s && (s.redact || s.redactPersonal || s.redactWords.length > 0));
}

/**
 * Is this site on the "never mask" list? A site whose keys are the user's own
 * gateway (a local relay) sends its own text as written.
 */
export function siteIsUnredacted(site: { unredacted?: boolean | null } | null | undefined): boolean {
  return site?.unredacted === true;
}
