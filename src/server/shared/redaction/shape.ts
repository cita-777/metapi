/**
 * A key can go to the vendor as a made-up key of its own form instead of a
 * placeholder (Options.shape): sk_w3axCByTQgK1Px… as sk_hYQWRBFmdHNI…, with
 * the same prefix, length and separators and the same kind of character in
 * each place. An agent's or a tool's check of a key's form passes, and the
 * model has no placeholder to remark on.
 *
 * It is made from the placeholder key as a placeholder is, so one key goes as
 * the same made-up one every turn, and it comes back as it was wherever the
 * vendor writes it. Only a secret's kind, of >= 8 characters with >= 6 made up,
 * and only letters, digits, '-', '_' and '.'.
 */
import { createHmac } from 'node:crypto';
import { kindCats } from './rules.js';
import { placeholder, shapeKind, shapeList, shapeState, setShape, signingKey, valueOf } from './store.js';

const MIN_SHAPE = 8;
const MIN_RANDOM = 6;

/** Name a key's kind across more than one part; kept as they are. */
const KEY_PREFIXES = ['sk-ant-api03-', 'sk-ant-oat01-', 'sk-ant-admin01-', 'sk-proj-', 'sk-svcacct-', 'sk-or-v1-', 'github_pat_'];

/** The start of v that names its kind and stays as it is. */
function keyHead(v: string): string {
  for (const p of KEY_PREFIXES) if (v.startsWith(p)) return p;
  if (v.startsWith('AKIA') || v.startsWith('ASIA')) return v.slice(0, 4);
  for (let i = 0; i < v.length && i <= 4; i += 1) {
    const c = v[i];
    if ((c === '-' || c === '_') && i > 0) return v.slice(0, i + 1);
    if (!(/[A-Za-z]/.test(c))) break;
  }
  return '';
}

/** A name before = or : and the value after it. */
const NAMED_VALUE = /^[A-Za-z_][A-Za-z0-9_.-]*[ \t]*[=:][ \t]*()/;

/** Part a value found with its name (密钥 OPENAI_API_KEY=sk_…) into both. */
export function splitName(v: string): { name: string; key: string } {
  const m = NAMED_VALUE.exec(v);
  if (!m) return { name: '', key: v };
  const end = m.index + m[0].length;
  return { name: v.slice(0, end), key: v.slice(end) };
}

function shapeByte(c: string): boolean {
  return /[A-Za-z0-9._-]/.test(c);
}

/** The made-up key v of kind goes as, if it may go as one. */
export function shapeOf(kind: string, v: string): { text: string; ok: boolean } {
  if (kindCats[kind] || kind === 'TERM' || v.length < MIN_SHAPE) return { text: '', ok: false };
  for (const c of v) if (!shapeByte(c)) return { text: '', ok: false };
  const head = keyHead(v);
  const rest = v.slice(head.length);
  let hexLower = true;
  let hexUpper = true;
  for (const c of rest) {
    if ((c >= '0' && c <= '9') || c === '-' || c === '_' || c === '.') continue;
    if (c >= 'a' && c <= 'f') hexUpper = false;
    else if (c >= 'A' && c <= 'F') hexLower = false;
    else {
      hexLower = false;
      hexUpper = false;
    }
  }
  const seed = createHmac('sha256', signingKey()).update(`shape\0${kind}\0${v}`).digest();
  let stream: Buffer = Buffer.alloc(0);
  let n = 0;
  const next = (k: number): number => {
    if (stream.length === 0) {
      const c = Buffer.alloc(8);
      c.writeBigUInt64BE(BigInt(n));
      n += 1;
      stream = createHmac('sha256', seed).update(c).digest();
    }
    const b = stream[0];
    stream = stream.subarray(1);
    return b % k;
  };
  const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const lower = 'abcdefghijklmnopqrstuvwxyz';
  const digit = '0123456789';
  let out = head;
  let made = 0;
  for (const c of rest) {
    let set = '';
    if (c === '-' || c === '_' || c === '.') {
      set = '';
    } else if (hexLower) {
      set = digit + 'abcdef';
    } else if (hexUpper) {
      set = digit + 'ABCDEF';
    } else if (c >= 'A' && c <= 'Z') {
      set = upper;
    } else if (c >= 'a' && c <= 'z') {
      set = lower;
    } else {
      set = digit;
    }
    if (set === '') {
      out += c;
      continue;
    }
    made += 1;
    out += set[next(set.length)];
  }
  if (made < MIN_RANDOM) return { text: '', ok: false };
  return { text: out, ok: out !== v };
}

/** put for Options.shape: v as a made-up key of its form where it may go as one. */
export function shaped(kind: string, v: string): string {
  const { name, key } = splitName(v);
  const f = shapeOf(kind, key);
  if (!f.ok) return placeholder(kind, v);
  const state = shapeState(f.text);
  if (!state.taken) {
    setShape(f.text, kind, key);
  } else if (state.value !== key) {
    // another value's made-up key, which nothing ever is by chance
    return placeholder(kind, v);
  }
  return name + f.text;
}

/** Put back each made-up key in s, counting it in put where put isn't null. */
export function restoreShapes(s: string, put: Map<string, number> | null): string {
  let out = s;
  for (const f of shapeList()) {
    const pieces = out.split(f);
    const n = pieces.length - 1;
    if (n <= 0) continue;
    out = pieces.join(valueOf(f) ?? '');
    if (put) put.set(f, (put.get(f) ?? 0) + n);
  }
  return out;
}

/** How much of the end of s may be the start of a made-up key. */
export function shapeTail(s: string): number {
  let whole = 0;
  for (const f of shapeList()) {
    const i = s.lastIndexOf(f);
    if (i >= 0) whole = Math.max(whole, i + f.length);
  }
  let best = 0;
  for (const f of shapeList()) {
    for (let k = Math.min(f.length - 1, s.length - whole); k > best; k -= 1) {
      if (s.endsWith(f.slice(0, k))) {
        best = k;
        break;
      }
    }
  }
  return best;
}

/** Some made-up key is in b? */
export function hasShapesIn(b: string): boolean {
  return shapeList().some((f) => b.includes(f));
}

/** The kind a made-up key was made for. */
export function kindOfShape(f: string): string | undefined {
  return shapeKind(f);
}
