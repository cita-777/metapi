/**
 * Types shared by the redaction engine (`shared/redaction`).
 *
 * The engine is a TypeScript port of the privacy masking subsystem that
 * Magpie ships (internal/redact): what leaves the gateway has secrets, personal
 * data and the user's own words swapped for stable placeholders
 * (`{{API_KEY_k3v9x2mq}}`), and what the vendor answers has them swapped back.
 * The values themselves live in memory only.
 */

/** Which finder found a value (Hit.by). */
export const ByRule = 'rule';
export const ByYours = 'yours';
export const ByWord = 'word';
export const ByModel = 'model';
export const ByKnown = 'known';

/** What is done with a value of a kind other than masking it. */
export const ActionWarn = 'warn'; // sent as written, and recorded
export const ActionBlock = 'block'; // masked, and the request held back

/** A rule the user added: what its placeholders are called, and its prefix or pattern. */
export interface UserRule {
  kind: string;
  prefix?: string;
  /** RE2 (here: JS RegExp) pattern; group 1 when it has one, else all it matches. */
  regex?: string;
}

export interface Hit {
  kind: string;
  by: string;
  placeholder: string;
  /** '' masked, 'warn' sent as written, 'block' masked and the request held back. */
  action: '' | 'warn' | 'block';
  /** The first character (a key's prefix), never the value. */
  head: string;
  /** Length in characters. */
  len: number;
}

export interface Options {
  /** API keys, private keys, tokens, passwords. */
  secrets: boolean;
  /** Emails, phone numbers, ID and bank card numbers and the Categories below. */
  personal: boolean;
  /** The user's own: names, codenames, hosts. */
  words: string[];
  /** Match Words in any case. */
  wordsAnyCase: boolean;
  /** The user's own rules, masked with the secrets. */
  rules: UserRule[];
  /** Turns each personal-data category on or off by its id; absent = Category.on. */
  kinds: Record<string, boolean>;
  /** Send a key as a made-up key of its form instead of a placeholder. */
  shape: boolean;
  /** Per-kind actions other than masking (warn / block). */
  actions: Record<string, string>;
  /** Values the user lets go as written, any case. */
  allow: string[];
  /** Told of each value masked, warned of or blocked. */
  seen?: (hit: Hit) => void;
  /** Internal: spans a model found, by text (not used without a model). */
  found?: Map<string, Array<{ start: number; end: number; kind: string }>>;
  /** Internal: true when masking for a vendor (Mask, MaskJSON). */
  sent?: boolean;
}

export interface Span {
  start: number;
  end: number;
  kind: string;
  by: string;
}

export interface Category {
  id: string;
  kinds: string[];
  on: boolean;
}

export interface MaskResult {
  out: string;
  n: number;
}

/** A single built-in rule: one kind of value. */
export interface RuleDef {
  kind: string;
  re: RegExp;
  markers?: string[];
  fold?: string[];
  bound?: string;
  ok?: (v: string) => boolean;
  at?: (s: string, a: number, b: number) => boolean;
  fix?: (s: string, a: number, b: number) => { a: number; b: number; ok: boolean };
  back?: number;
  ahead?: number;
  cat?: string;
  yours?: boolean;
  anyGroup?: boolean;
  groups?: string[];
  groupOK?: Array<(v: string) => boolean>;
}
