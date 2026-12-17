/**
 * The privacy-masking settings: what Settings → Privacy stores, validated and
 * tidied, and what the engine turns into Options.
 *
 * Pure (no DB, no config), so the settings route, the boot hydration and the
 * proxy can all share one definition.
 */
import { CheckRules, RuleKind, checkActions, checkAllow } from './userRules.js';
import { CATEGORIES, kindCats } from './rules.js';
import type { Options, UserRule } from './types.js';

/** The settings row's key in the `settings` table. */
export const REDACTION_SETTING_KEY = 'redaction_settings';

const KNOWN_CATEGORIES = new Set(CATEGORIES.map((c) => c.id));

function asBoolean(value: unknown, fallback: boolean): boolean {
  return typeof value === 'boolean' ? value : fallback;
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((v): v is string => typeof v === 'string');
}

/** The user's words: trimmed, the empty and the repeated dropped. */
function normalizeWords(values: string[]): string[] {
  const out: string[] = [];
  for (const raw of values) {
    const v = raw.trim();
    if (v === '' || out.includes(v)) continue;
    out.push(v);
  }
  return out;
}

/** Only the categories the engine knows, as booleans. */
function normalizeKinds(value: unknown): Record<string, boolean> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  const out: Record<string, boolean> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (!KNOWN_CATEGORIES.has(k) || typeof v !== 'boolean') continue;
    out[k] = v;
  }
  return out;
}

/** The user's rules as they come from the API, before CheckRules tidies them. */
function normalizeRuleInput(value: unknown): UserRule[] {
  if (!Array.isArray(value)) return [];
  const out: UserRule[] = [];
  for (const raw of value) {
    if (!raw || typeof raw !== 'object') continue;
    const r = raw as Record<string, unknown>;
    out.push({
      kind: typeof r.kind === 'string' ? r.kind : '',
      prefix: typeof r.prefix === 'string' ? r.prefix : '',
      regex: typeof r.regex === 'string' ? r.regex : '',
    });
  }
  return out;
}

/**
 * Validate and tidy the settings. Throws an Error whose message is meant for
 * the settings response (a bad pattern, too many rules, an unknown kind).
 */
export function normalizeRedactionSettings(input: unknown): RedactionSettings {
  const base = defaultRedactionSettings();
  if (input === undefined || input === null) return base;
  if (typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('redaction settings must be an object');
  }
  const raw = input as Record<string, unknown>;
  const rules = CheckRules(normalizeRuleInput(raw.redactRules ?? raw.rules));
  const allow = checkAllow(asStringArray(raw.redactAllow ?? raw.allow));
  const actions = checkActions((
    raw.redactActions ?? raw.actions
  ) as Record<string, string> | undefined);
  return {
    // A row written before the master switch existed is on when it asked for
    // masking; a new row starts off.
    enabled: asBoolean(raw.enabled, raw.redact !== undefined || raw.redactPersonal !== undefined
      ? (asBoolean(raw.redact, false) || asBoolean(raw.redactPersonal, false))
      : base.enabled),
    redact: asBoolean(raw.redact, base.redact),
    redactPersonal: asBoolean(raw.redactPersonal, base.redactPersonal),
    redactKinds: normalizeKinds(raw.redactKinds ?? raw.kinds),
    redactWords: normalizeWords(asStringArray(raw.redactWords ?? raw.words)),
    redactWordsAnyCase: asBoolean(raw.redactWordsAnyCase ?? raw.wordsAnyCase, base.redactWordsAnyCase),
    redactRules: rules,
    redactActions: actions,
    redactAllow: allow,
    redactShape: asBoolean(raw.redactShape ?? raw.shape, base.redactShape),
  };
}

/** The settings as the engine's kinds name them (for the UI's per-kind list). */
export function redactionKinds(): string[] {
  const out: string[] = [];
  for (const [kind, cats] of Object.entries(kindCats)) {
    if (cats.length > 0 && !out.includes(kind)) out.push(kind);
  }
  return out;
}

/** The kind name a per-kind action setting may use. */
export function redactionKindName(kind: string): string {
  return RuleKind(kind);
}


/** Everything off: the default settings. */
export function defaultOptions(): Options {
  return {
    secrets: false,
    personal: false,
    words: [],
    wordsAnyCase: false,
    rules: [],
    kinds: {},
    shape: false,
    actions: {},
    allow: [],
  };
}

/** The shape the settings store keeps the privacy masking settings in. */
export interface RedactionSettings {
  /** The master switch: off means nothing is masked, whatever the sections say. */
  enabled: boolean;
  /** Mask secrets (API keys, private keys, tokens, passwords). */
  redact: boolean;
  /** Mask personal data (emails, phone numbers, ID and bank card numbers…). */
  redactPersonal: boolean;
  /** Per-category switches: ssn, passport, iban, birthday, mac, serial, home, userhost, ip, bucket. */
  redactKinds: Record<string, boolean>;
  /** The user's own words. */
  redactWords: string[];
  /** Match the user's words in any case. */
  redactWordsAnyCase: boolean;
  /** The user's own rules. */
  redactRules: UserRule[];
  /** Per-kind actions other than masking: warn / block. */
  redactActions: Record<string, string>;
  /** Values to let go as written. */
  redactAllow: string[];
  /** Send a key as a made-up key of its form instead of a placeholder. */
  redactShape: boolean;
}

export function defaultRedactionSettings(): RedactionSettings {
  return {
    enabled: false,
    redact: false,
    redactPersonal: false,
    redactKinds: {},
    redactWords: [],
    redactWordsAnyCase: false,
    redactRules: [],
    redactActions: {},
    redactAllow: [],
    redactShape: false,
  };
}

/** Does anything in the settings ask for masking? */
export function redactionWanted(s: RedactionSettings): boolean {
  return s.enabled && (s.redact || s.redactPersonal || s.redactWords.length > 0 || s.redactRules.length > 0);
}

/** Turn the settings into engine options. */
export function optionsFromSettings(s: RedactionSettings, seen?: Options['seen']): Options {
  // The master switch gates preview too: what the page shows must be what the
  // proxy would do.
  if (!s.enabled) return { ...defaultOptions(), seen };
  return {
    secrets: s.redact,
    personal: s.redactPersonal,
    words: s.redactWords,
    wordsAnyCase: s.redactWordsAnyCase,
    rules: s.redactRules,
    kinds: s.redactKinds,
    shape: s.redactShape,
    actions: s.redactActions,
    allow: s.redactAllow,
    seen,
  };
}

/** The kinds a per-kind action may name: every built-in kind plus CUSTOM and user kinds. */
export function knownKindNames(): string[] {
  const out: string[] = [];
  for (const c of CATEGORIES) {
    for (const k of c.kinds) if (!out.includes(k)) out.push(k);
  }
  for (const k of ['PRIVATE_KEY', 'API_KEY', 'TOKEN', 'PASSWORD', 'SECRET', 'EMAIL', 'ID_CARD', 'PHONE', 'BANK_CARD', 'TERM', 'CUSTOM']) {
    if (!out.includes(k)) out.push(k);
  }
  return out;
}
