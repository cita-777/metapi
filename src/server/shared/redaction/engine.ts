/**
 * Mask, Preview: the engine that swaps values for placeholders.
 *
 * A faithful port of Magpie's `internal/redact` masking loop: the user's own
 * words, then the rules (a user's rule first, so where it and a built-in find
 * the same value the value keeps the user's kind), the known values from
 * earlier requests, the JSON-escape handling for tool-call arguments, and the
 * checks that keep IDs, JSON numbers and decimals out of the personal data.
 */
import type { MaskResult, Options, RuleDef, Span } from './types.js';
import { ActionBlock, ActionWarn, ByKnown, ByRule, ByWord, ByYours } from './types.js';
import { RULES, kindCats } from './rules.js';
import { customRules } from './userRules.js';
import {
  ALNUM, DIGITS, containsAny, trimCutset,
} from './validators.js';
import {
  covers, hint, knownSpans, placeholder, sentKnownSpans, shapeList, tag,
} from './store.js';
import { shapeOf, shaped, splitName } from './shape.js';

/** A user word matched in any case, by word. */
const ANY_CASE = new Map<string, RegExp>();

function anyCase(w: string): RegExp {
  const cached = ANY_CASE.get(w);
  if (cached) return cached;
  const re = new RegExp(w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
  ANY_CASE.set(w, re);
  return re;
}

const SUBMATCH = new WeakMap<RegExp, RegExp>();

/** The pattern as `exec` gives Go's FindAllStringSubmatchIndex shape. */
function submatchRegex(re: RegExp): RegExp {
  const cached = SUBMATCH.get(re);
  if (cached) return cached;
  const flags = `${[...new Set(`${re.flags.replace(/[gy]/g, '')}gd`)].join('')}`;
  const built = new RegExp(re.source, flags);
  SUBMATCH.set(re, built);
  return built;
}

/** All matches of re in s, each as Go's [start, end, g1s, g1e, …] (-1 unmatched). */
export function allSubmatches(re: RegExp, s: string): number[][] {
  const rx = submatchRegex(re);
  rx.lastIndex = 0;
  const out: number[][] = [];
  for (;;) {
    const m = rx.exec(s);
    if (!m) break;
    const row: number[] = [m.index, m.index + m[0].length];
    const groups = (m as RegExpExecArray & { indices?: Array<[number, number] | undefined> }).indices;
    if (groups) {
      for (let g = 1; g < groups.length; g += 1) {
        const range = groups[g];
        if (range) row.push(range[0], range[1]);
        else row.push(-1, -1);
      }
    }
    out.push(row);
    if (m[0].length === 0) rx.lastIndex += 1;
  }
  return out;
}

function lowerASCII(s: string): string {
  let out = '';
  let changed = false;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 65 && c <= 90) {
      out += String.fromCharCode(c + 32);
      changed = true;
    } else {
      out += s[i];
    }
  }
  return changed ? out : s;
}

/** The finder a rule is, for Hit.by. */
function by(r: RuleDef): string {
  return r.yours ? ByYours : ByRule;
}

/**
 * r's matches in s, lower being lowerASCII(s), as Go's
 * FindAllStringSubmatchIndex has them: in all of s, or, for a rule with a
 * focused search window (ahead set), only around its fold markers.
 */
function ruleMatches(r: RuleDef, s: string, lower: string): number[][] {
  if (!r.ahead) return allSubmatches(r.re, s);
  const windows: Array<[number, number]> = [];
  for (const f of r.fold ?? []) {
    for (let i = 0; ;) {
      const j = lower.indexOf(f, i);
      if (j < 0) break;
      const at = j;
      i = at + f.length;
      let start = Math.max(0, at - (r.back ?? 0));
      const nl = s.lastIndexOf('\n', at - 1);
      if (nl >= start) {
        start = nl + 1;
      } else if (start > 0) {
        while (start < at && (ALNUM + '_.-').includes(s[start - 1])) start += 1;
        if (start === at && (ALNUM + '_').includes(s[at - 1])) continue; // inside a longer word
      }
      windows.push([start, Math.min(s.length, i + (r.ahead ?? 0))]);
    }
  }
  windows.sort((x, y) => x[0] - y[0]);
  const out: number[][] = [];
  for (let k = 0; k < windows.length; k += 1) {
    let w = windows[k];
    while (k + 1 < windows.length && windows[k + 1][0] <= w[1]) {
      k += 1;
      w = [w[0], Math.max(w[1], windows[k][1])];
    }
    for (const m of allSubmatches(r.re, s.slice(w[0], w[1]))) {
      for (let x = 0; x < m.length; x += 1) {
        if (m[x] >= 0) m[x] += w[0];
      }
      out.push(m);
    }
  }
  return out;
}

/** Does s[a:b] pass r's bounds and checks? */
function takes(r: RuleDef, s: string, a: number, b: number, ok?: (v: string) => boolean): boolean {
  if (b <= a) return false;
  if (r.bound && ((a > 0 && r.bound.includes(s[a - 1])) || (b < s.length && r.bound.includes(s[b])))) {
    return false;
  }
  if (ok && !ok(s.slice(a, b))) return false;
  return !r.at || r.at(s, a, b);
}

/** The engine's put: a placeholder, or with Options.shape a made-up key. */
export function putFor(o: Options): (kind: string, v: string) => string {
  return o.shape ? shaped : placeholder;
}

const PLACEHOLDER_RE = /\{\{[A-Z][A-Z0-9_]*_[a-z2-7]{8}\}\}/g;

/** Put each found value in place of what it is, first and longest winning. */
export function apply(s: string, found: Span[], put: (kind: string, v: string) => string, o: Options): MaskResult {
  if (found.length === 0) return { out: s, n: 0 };
  let spans = outsideShapes(s, found);
  if (s.includes('{{')) {
    PLACEHOLDER_RE.lastIndex = 0;
    const existing: Array<[number, number]> = [];
    for (const m of s.matchAll(PLACEHOLDER_RE)) existing.push([m.index ?? 0, (m.index ?? 0) + m[0].length]);
    spans = spans.filter((f) => !existing.some(([a, b]) => f.start < b && f.end > a));
    if (spans.length === 0) return { out: s, n: 0 };
  }
  // the first to start, and of those the longest, wins where they overlap;
  // of two the same, the rule found first, so a value's placeholder is the
  // same every time
  spans.sort((x, y) => (x.start !== y.start ? x.start - y.start : y.end - x.end));
  let out = '';
  let last = 0;
  let next = 0;
  let n = 0;
  for (const f of spans) {
    if (f.start < next) continue;
    next = f.end;
    const v = s.slice(f.start, f.end);
    if (allows(o, v)) continue;
    const act = o.actions?.[f.kind];
    const action = act === ActionWarn || act === ActionBlock ? act : '';
    const { head, len } = hint(f.kind, v);
    if (action === ActionWarn) {
      o.seen?.({ kind: f.kind, by: f.by, placeholder: tag(f.kind, v), action: ActionWarn, head, len });
      continue;
    }
    const ph = put(f.kind, v);
    out += s.slice(last, f.start) + ph;
    o.seen?.({ kind: f.kind, by: f.by, placeholder: ph, action: ActionBlock === action ? ActionBlock : '', head, len });
    last = f.end;
    n += 1;
  }
  out += s.slice(last);
  return { out, n };
}

/** Does the user let v go as written (Options.allow)? */
function allows(o: Options, v: string): boolean {
  if (!o.allow || o.allow.length === 0) return false;
  const lower = v.toLowerCase();
  return o.allow.some((a) => trimCutset(a, ' \t\r\n').toLowerCase() === lower);
}

/** found without what lies in a made-up key already in s. */
function outsideShapes(s: string, found: Span[]): Span[] {
  const list = shapeList();
  if (list.length === 0) return found;
  const spans = [...found];
  for (const f of list) {
    for (let i = 0; ;) {
      const j = s.indexOf(f, i);
      if (j < 0) break;
      const a = j;
      const z = j + f.length;
      for (let k = spans.length - 1; k >= 0; k -= 1) {
        if (spans[k].start < z && spans[k].end > a) spans.splice(k, 1);
      }
      i = z;
    }
  }
  return spans;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function isHexOrHyphen(c: string): boolean {
  return c === '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

function idShaped(v: string): boolean {
  return UUID_RE.test(v) || (v.length >= 32 && !v.includes('-'));
}

/** The id s[a:b] is in, or is: a run of hex digits and hyphens that is one. */
function idAround(s: string, a: number, b: number): { l: number; r: number; ok: boolean } {
  let l = a;
  let r = b;
  while (l > 0 && isHexOrHyphen(s[l - 1])) l -= 1;
  while (r < s.length && isHexOrHyphen(s[r])) r += 1;
  while (l < r && s[l] === '-') l += 1;
  while (r > l && s[r - 1] === '-') r -= 1;
  if (a < l || b > r) return { l: 0, r: 0, ok: false };
  if (/[^\x00-\x7f]/.test(s.slice(l, r)) || !idShaped(s.slice(l, r))) return { l: 0, r: 0, ok: false };
  return { l, r, ok: true };
}

/** The field's name's words in lower case: next_page_token → next, page, token. */
function nameWords(name: string): string[] {
  const out: string[] = [];
  let w = '';
  const flush = () => {
    if (w) {
      out.push(w);
      w = '';
    }
  };
  for (let i = 0; i < name.length; i += 1) {
    const c = name[i];
    if (c === '_' || c === '-' || c === '.') {
      flush();
    } else if (c >= 'A' && c <= 'Z') {
      if (i > 0 && name[i - 1] >= 'a' && name[i - 1] <= 'z') flush();
      w += c.toLowerCase();
    } else {
      w += c;
    }
  }
  flush();
  return out;
}

/** Is the field whose value starts at s[at] named for a credential? */
function credentialField(s: string, at: number): boolean {
  let i = at;
  while (i > 0 && ' \t"\'\\'.includes(s[i - 1])) i -= 1;
  if (i === 0 || (s[i - 1] !== ':' && s[i - 1] !== '=')) return false;
  i -= 1;
  while (i > 0 && ' \t"\'\\'.includes(s[i - 1])) i -= 1;
  let j = i;
  while (j > 0 && (ALNUM + '_.-').includes(s[j - 1])) j -= 1;
  const words = nameWords(s.slice(j, i));
  if (words.length < 2 && (words.length === 0 || words[0] === 'key')) return false;
  if (words[words.length - 1] === 'id' || words[words.length - 1] === 'ids'
    || words[words.length - 1] === 'uuid' || words[words.length - 1] === 'guid') return false;
  for (const w of words) {
    if (['page', 'next', 'cursor', 'continuation', 'csrf', 'xsrf', 'trace', 'request', 'idempotency',
      'sync', 'nonce', 'hash', 'digest', 'checksum', 'sha', 'fingerprint', 'etag'].includes(w)) return false;
  }
  return true;
}

/** found without what is in an id of s, but for what the user chose and credentials. */
function noIDs(s: string, found: Span[]): Span[] {
  return found.filter((f) => {
    if (f.by === ByWord || f.by === ByYours) return true;
    const around = idAround(s, f.start, f.end);
    if (!around.ok) return true;
    if (f.start > around.l || f.end < around.r) return false; // a piece of an id
    if (f.by === ByKnown) return true;
    if (f.by === ByRule) {
      if (f.kind === 'PASSWORD' || f.kind === 'API_KEY' || f.kind === 'TOKEN' || f.kind === 'PRIVATE_KEY') return true;
      if (f.kind === 'SECRET') return credentialField(s, around.l);
    }
    return false;
  });
}

function inDecimal(s: string, a: number, b: number): boolean {
  const isDigit = (i: number) => i >= 0 && i < s.length && s[i] >= '0' && s[i] <= '9';
  return (isDigit(a) && a >= 2 && s[a - 1] === '.' && isDigit(a - 2))
    || (isDigit(b - 1) && b + 1 < s.length && s[b] === '.' && isDigit(b + 1));
}

/** Is s[a:b] all of a bare JSON number ("key": 17929036837)? */
function jsonNumber(s: string, a: number, b: number): boolean {
  if (a >= b || trimCutset(s.slice(a, b), DIGITS) !== '') return false;
  const space = (c: string) => c === ' ' || c === '\t' || c === '\n' || c === '\r';
  let k = b;
  while (k < s.length && space(s[k])) k += 1;
  if (k < s.length && !',}]'.includes(s[k])) return false;
  let i = a - 1;
  while (i >= 0 && space(s[i])) i -= 1;
  if (i < 0) return false;
  if (s[i] === ':') {
    for (i -= 1; i >= 0 && space(s[i]); i -= 1) { /* skip */ }
    return i >= 0 && s[i] === '"';
  }
  if (s[i] === '[' || s[i] === ',') {
    for (; i >= 0; i -= 1) {
      if (s[i] === '[') return true;
      if (!(DIGITS + ',.-+eE').includes(s[i]) && !space(s[i])) return false;
    }
  }
  return false;
}

/**
 * found without what is a piece of a decimal number or a bare JSON number.
 * Only personal data's kinds: a secret is masked wherever it is, and what the
 * user chose (their words, their rules) stays theirs.
 */
function noNumbers(s: string, found: Span[]): Span[] {
  return found.filter((f) => {
    if (!kindCats[f.kind]) return true;
    if (f.by === ByWord || f.by === ByYours) return true;
    return !(inDecimal(s, f.start, f.end) || jsonNumber(s, f.start, f.end));
  });
}

/**
 * s, JSON text, as long as s and read as the vendor reads it once unescaped:
 * an escape that stands for a control character has its letter read as one,
 * and a \u escape's digits as line breaks, so neither starts or ends a word.
 */
export function unescapedView(s: string): string {
  if (!s.includes('\\')) return s;
  const b = [...s];
  for (let i = 0; i + 1 < b.length; i += 1) {
    if (b[i] !== '\\') continue;
    i += 1;
    switch (b[i]) {
      case 'n': case 'b': case 'f':
        b[i] = '\n';
        break;
      case 'r':
        b[i] = '\r';
        break;
      case 't':
        b[i] = '\t';
        break;
      case 'u':
        for (let j = i; j < i + 5 && j < b.length; j += 1) b[j] = '\n';
        i += 4;
        break;
      default:
        break;
    }
  }
  return b.join('');
}

/** put given each value unescaped, as the vendor and the agent read it. */
export function unescapedPut(put: (kind: string, v: string) => string): (kind: string, v: string) => string {
  return (kind, v) => {
    if (v.includes('\\')) {
      try {
        v = JSON.parse(`"${v}"`) as string;
      } catch {
        // not a JSON string's text: as it is
      }
    }
    return put(kind, v);
  };
}

/** found with no value starting or ending inside one of the escapes of s. */
function outsideEscapes(s: string, found: Span[]): Span[] {
  if (found.length === 0 || !s.includes('\\')) return found;
  const from = new Int32Array(s.length + 1);
  const to = new Int32Array(s.length + 1);
  for (let i = 0; i < s.length; i += 1) {
    if (s[i] !== '\\') continue;
    let n = 2;
    if (i + 1 < s.length && s[i + 1] === 'u') n = 6;
    const end = Math.min(i + n, s.length);
    for (let j = i + 1; j < end; j += 1) {
      from[j] = i + 1;
      to[j] = end + 1;
    }
    i = end - 1;
  }
  const out: Span[] = [];
  for (const f of found) {
    let { start, end } = f;
    if (to[start] > 0) start = to[start] - 1;
    if (from[end] > 0) end = from[end] - 1;
    if (start < end) out.push({ ...f, start, end });
  }
  return out;
}

/** The masking loop: what o covers in s becomes what put makes of each value. */
export function mask(raw: string, o: Options, put: (kind: string, v: string) => string, escaped: boolean): MaskResult {
  if (raw.length < 3) return { out: raw, n: 0 };
  let s = raw;
  if (escaped) {
    s = unescapedView(raw);
    put = unescapedPut(put);
  }
  let found: Span[] = [];
  for (const w of o.words ?? []) {
    const word = w.trim();
    if (word.length < 2) continue;
    if (o.wordsAnyCase) {
      for (const m of s.matchAll(anyCase(word))) {
        const a = m.index ?? 0;
        found.push({ start: a, end: a + m[0].length, kind: 'TERM', by: ByWord });
      }
    } else {
      for (let i = 0; ;) {
        const j = s.indexOf(word, i);
        if (j < 0) break;
        found.push({ start: j, end: j + word.length, kind: 'TERM', by: ByWord });
        i = j + word.length;
      }
    }
  }
  let all = RULES;
  if (o.secrets && (o.rules?.length ?? 0) > 0) all = [...customRules(o.rules ?? []), ...RULES];
  let lower = '';
  const split: Array<{ start: number; end: number }> = [];
  for (const r of all) {
    if (!covers(o, r.cat ?? '')) continue;
    if (r.markers && r.markers.length > 0 && !containsAny(s, r.markers)) continue;
    if (r.fold && r.fold.length > 0) {
      if (lower === '') lower = lowerASCII(s);
      if (!containsAny(lower, r.fold)) continue;
    }
    for (const m of ruleMatches(r, s, lower)) {
      if (r.groups && r.groups.length > 0) {
        let took = false;
        for (let g = 0; g < r.groups.length; g += 1) {
          const a = m[2 * g + 2];
          const b = m[2 * g + 3];
          if (a >= 0 && takes(r, s, a, b, r.groupOK?.[g])) {
            found.push({ start: a, end: b, kind: r.groups[g], by: by(r) });
            took = true;
          }
        }
        if (took) split.push({ start: m[2], end: m[1] });
        continue;
      }
      let a = m[0];
      let b = m[1];
      for (let g = 1; 2 * g + 1 < m.length; g += 1) {
        if (m[2 * g] >= 0) {
          a = m[2 * g];
          b = m[2 * g + 1];
          break;
        }
        if (!r.anyGroup) break;
      }
      let ok = r.ok;
      if (r.fix) {
        const fixed = r.fix(s, a, b);
        if (!fixed.ok) continue;
        a = fixed.a;
        b = fixed.b;
        ok = undefined;
      }
      if (takes(r, s, a, b, ok)) found.push({ start: a, end: b, kind: r.kind, by: by(r) });
    }
  }
  for (const sp of split) {
    found = found.filter((f) => !(f.kind === 'EMAIL' && f.start === sp.start && f.end <= sp.end));
  }
  found.push(...(o.sent ? sentKnownSpans(s, o) : knownSpans(s, o)));
  if (escaped) found = outsideEscapes(raw, found);
  return apply(raw, noNumbers(s, noIDs(s, found)), put, o);
}

/** Swaps what o covers in s for placeholders, and says how many. */
export function Mask(s: string, o: Options): MaskResult {
  const opts: Options = { ...o, sent: true };
  return mask(s, opts, putFor(opts), false);
}

/**
 * Preview is Mask with nothing remembered: each value goes as the placeholder
 * (or made-up key) it would have, which isn't kept for Restore or as a value
 * seen before.
 */
export function Preview(s: string, o: Options): string {
  let put = tag;
  if (o.shape) {
    put = (kind, v) => {
      const { name, key } = splitName(v);
      const f = shapeOf(kind, key);
      return f.ok ? name + f.text : tag(kind, v);
    };
  }
  return mask(s, { ...o, sent: false }, put, false).out;
}

