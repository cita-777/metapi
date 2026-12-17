/**
 * Scrubbing is for what is kept rather than sent — the request archive, the
 * debug traces: a secret goes for good, as [REDACTED:KIND], with no placeholder
 * made and nothing held to put it back. Everything Mask finds as a secret goes,
 * and whatever is in a field or header named for one (Authorization, x-api-key,
 * Cookie, access_token, client_secret…), whatever it looks like.
 */
import { createHash } from 'node:crypto';
import type { Options } from './types.js';
import { mask } from './engine.js';
import { walk } from './json.js';
import { knownGeneration } from './store.js';
import { CATEGORIES, SECRET_NAMES_PATTERN } from './rules.js';

/** What a field or header named for a secret holds once scrubbed. */
export const SCRUBBED = '[REDACTED]';

const SECRET_NAME = new RegExp(`(?:${SECRET_NAMES_PATTERN})|authori[sz]ation|cookie|^key$`, 'i');

/** Does a field or header called name hold a secret? Not a count of tokens. */
export function secretName(name: string): boolean {
  const n = name.toLowerCase();
  return SECRET_NAME.test(n) && !n.endsWith('tokens') && !n.endsWith('token_count');
}

/** Every built-in category, on: what is kept must not carry personal data either. */
const ALL_KINDS: Record<string, boolean> = Object.fromEntries(CATEGORIES.map((c) => [c.id, true]));

/** The scrubber's baseline: all built-in secrets and personal data, no allow list. */
const SCRUB_OPTIONS: Options = {
  secrets: true,
  personal: true,
  words: [],
  wordsAnyCase: false,
  rules: [],
  kinds: ALL_KINDS,
  shape: false,
  actions: {},
  allow: [],
};

/** Extra values the user asked to mask (their own words/rules) belong in logs too. */
export type ScrubExtras = Pick<Options, 'words' | 'wordsAnyCase' | 'rules'>;

function scrubOptions(extras?: ScrubExtras): Options {
  if (!extras) return SCRUB_OPTIONS;
  return { ...SCRUB_OPTIONS, ...extras };
}

function scrubbed(kind: string): string {
  return `[REDACTED:${kind}]`;
}

const MEMO_MIN = 256;
const MEMO_ENTRIES = 1 << 15;

interface MemoEntry {
  gen: number;
  out: string;
}

const memo = new Map<string, MemoEntry>();

/** Take the secrets and personal data Mask finds out of s. */
export function Scrub(s: string, extras?: ScrubExtras): string {
  // Custom words/rules make the output depend on settings, so only the plain
  // baseline is memoized.
  if (extras || s.length < MEMO_MIN) return scrub(s, extras);
  const gen = knownGeneration();
  const key = createHash('sha256').update(s).digest('hex');
  const hit = memo.get(key);
  if (hit && hit.gen === gen) return hit.out === s ? s : hit.out;
  const out = scrub(s);
  if (memo.size >= MEMO_ENTRIES) {
    // two generations: let the oldest half go
    let n = 0;
    for (const k of memo.keys()) {
      memo.delete(k);
      n += 1;
      if (n >= MEMO_ENTRIES / 2) break;
    }
  }
  memo.set(key, { gen, out });
  return out;
}

function scrub(s: string, extras?: ScrubExtras): string {
  return mask(s, scrubOptions(extras), (kind) => scrubbed(kind), false).out;
}

/** A header's value with its secrets taken out. */
export function ScrubHeader(name: string, value: string, extras?: ScrubExtras): string {
  const v = value.trim().toLowerCase();
  if (secretName(name) || v.startsWith('bearer ') || v.startsWith('basic ')) return SCRUBBED;
  return Scrub(value, extras);
}

function scrubJSONText(b: string, extras?: ScrubExtras): { out: string; ok: boolean } {
  const r = walk(b, (_path, key, s) => {
    if (s.startsWith('data:')) return s;
    if (key !== '' && secretName(key)) return SCRUBBED;
    return Scrub(s, extras);
  });
  return { out: r.out, ok: r.ok };
}

/** A body with its secrets and personal data taken out: JSON string by string, a stream event by event. */
export function ScrubJSON(body: string, extras?: ScrubExtras): string {
  const whole = scrubJSONText(body, extras);
  if (whole.ok) return whole.out;
  // a stream's events each as JSON, line by line; anything else as text
  const lines = body.split(/(?<=\n)/);
  for (let i = 0; i < lines.length; i += 1) {
    const l = lines[i];
    if (l.startsWith('data:')) {
      const rest = l.slice(5);
      const trimmed = rest.trim();
      if (trimmed !== '') {
        const event = scrubJSONText(trimmed, extras);
        if (event.ok) {
          const eol = l.match(/[\r\n]*$/)?.[0] ?? '';
          lines[i] = `data: ${event.out}${eol}`;
          continue;
        }
      }
    }
    lines[i] = Scrub(l, extras);
  }
  return lines.join('');
}
