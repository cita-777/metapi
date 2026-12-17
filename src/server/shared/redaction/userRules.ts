/**
 * The user's own rules (Settings → Privacy): a secret the built-in rules don't
 * know, a gateway's key say. A rule says what its placeholders are called and
 * the prefix its values start with, or a pattern for them.
 */
import type { RuleDef, UserRule } from './types.js';

export const MAX_RULES = 32;
export const MAX_KIND = 24;
export const MAX_PREFIX = 64;
export const MIN_PREFIX = 3;
export const MAX_REGEX = 300;
const PREFIX_TAIL = '[A-Za-z0-9_\\-]{8,}';
const CUSTOM_KIND = 'CUSTOM';
const MIN_CUSTOM_LEN = 4;

/**
 * kind as a placeholder has it: upper case letters, digits and _, starting
 * with a letter, at most 24 long; '' is CUSTOM.
 */
export function RuleKind(kind: string): string {
  let k = '';
  for (const r of kind.trim().toUpperCase()) {
    if ((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r === '_') k += r;
    else if (r === ' ' || r === '-' || r === '.') k += '_';
  }
  k = k.replace(/^_+|_+$/g, '');
  if (k === '') return CUSTOM_KIND;
  if (k[0] < 'A' || k[0] > 'Z') k = `${CUSTOM_KIND}_${k}`;
  if (k.length > MAX_KIND) k = k.slice(0, MAX_KIND).replace(/_+$/, '');
  return k;
}

/** Is k written as a placeholder names a kind (API_KEY, a rule's own)? */
export function KindName(k: string): boolean {
  return k !== '' && RuleKind(k) === k;
}

function quoteMeta(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function compileRule(r: UserRule): RegExp {
  if (r.prefix) return new RegExp(quoteMeta(r.prefix) + PREFIX_TAIL);
  return new RegExp(r.regex ?? '');
}

/** Run a pattern once; a global flag would make `test` stateful. */
function compiledTest(re: RegExp, s: string): boolean {
  re.lastIndex = 0;
  return re.test(s);
}

/**
 * Tidy the user's rules (the kind as a placeholder has it, spaces trimmed, the
 * empty and repeated dropped) and say what is wrong with one that can't be
 * used.
 */
export function CheckRules(input: readonly UserRule[]): UserRule[] {
  const out: UserRule[] = [];
  for (const raw of input) {
    const r: UserRule = {
      kind: raw.kind ?? '',
      prefix: (raw.prefix ?? '').trim(),
      regex: (raw.regex ?? '').trim(),
    };
    if (!r.prefix && !r.regex) continue;
    r.kind = RuleKind(r.kind);
    if (r.prefix && r.regex) {
      throw new Error(`a masking rule has a prefix or a regular expression, not both: ${r.kind}`);
    }
    if (r.prefix && (r.prefix.length < MIN_PREFIX || r.prefix.length > MAX_PREFIX)) {
      throw new Error(`a masking rule's prefix is ${MIN_PREFIX} to ${MAX_PREFIX} characters long, not "${r.prefix}"`);
    }
    if ((r.regex ?? '').length > MAX_REGEX) {
      throw new Error(`a masking rule's regular expression is at most ${MAX_REGEX} characters long`);
    }
    let re: RegExp;
    try {
      re = compileRule(r);
    } catch (error) {
      throw new Error(`the masking rule ${r.kind} has a regular expression that doesn't work: ${(error as Error).message}`);
    }
    if (compiledTest(re, '')) {
      throw new Error(`the masking rule ${r.kind} matches nothing at all, so it would mask everywhere: ${r.regex}`);
    }
    if (!out.some((o) => o.kind === r.kind && o.prefix === r.prefix && o.regex === r.regex)) out.push(r);
  }
  if (out.length > MAX_RULES) throw new Error(`at most ${MAX_RULES} masking rules, not ${out.length}`);
  return out;
}

/** Each rule's pattern once it is made (Mask runs on every string of every request). */
const COMPILED = new Map<string, RegExp | null>();

/** The user's rules as Mask runs them, the ones that work. */
export function customRules(input: readonly UserRule[]): RuleDef[] {
  const out: RuleDef[] = [];
  for (const r of input) {
    const prefix = (r.prefix ?? '').trim();
    const regex = (r.regex ?? '').trim();
    if (!prefix && !regex) continue;
    if (regex.length > MAX_REGEX) continue;
    const cacheKey = JSON.stringify([r.kind, prefix, regex]);
    let re = COMPILED.get(cacheKey);
    if (re === undefined) {
      try {
        const built = compileRule({ kind: r.kind, prefix, regex });
        re = compiledTest(built, '') ? null : built;
      } catch {
        re = null;
      }
      COMPILED.set(cacheKey, re);
    }
    if (!re) continue;
    const def: RuleDef = {
      kind: RuleKind(r.kind),
      re,
      yours: true,
      ok: (v) => v.length >= MIN_CUSTOM_LEN,
    };
    if (prefix) def.markers = [prefix];
    out.push(def);
  }
  return out;
}

// ---- the other settings limits (Magpie's settings/masking.go) --------------------

/** How many values the allow list may hold, and how long each. */
export const MAX_ALLOW = 200;
export const MAX_ALLOW_LEN = 256;

/** The values to let go as written: trimmed, each value once whatever its case. */
export function checkAllow(values: readonly string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of values) {
    const v = raw.trim();
    if (v === '' || seen.has(v.toLowerCase())) continue;
    if (v.length > MAX_ALLOW_LEN) throw new Error(`a value the masking lets go is at most ${MAX_ALLOW_LEN} characters`);
    seen.add(v.toLowerCase());
    out.push(v);
  }
  if (out.length > MAX_ALLOW) throw new Error(`the masking lets at most ${MAX_ALLOW} values go`);
  return out;
}

/**
 * Per-kind actions other than masking: warn / block for a kind named as a
 * placeholder names one. '' and 'mask' are the default and left out.
 */
export function checkActions(map: Record<string, string> | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [rawKey, rawAction] of Object.entries(map ?? {})) {
    const k = rawKey.trim();
    const a = rawAction.trim().toLowerCase();
    if (a === '' || a === 'mask') continue;
    if (a !== 'warn' && a !== 'block') {
      throw new Error(`what is done with a kind of value found must be mask, warn or block, not "${rawAction}"`);
    }
    if (!KindName(k)) throw new Error(`"${k}" isn't a kind of value masking finds`);
    out[k] = a;
  }
  return out;
}
