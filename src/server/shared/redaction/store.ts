/**
 * The placeholders and what they stand for.
 *
 * A placeholder is the same for the same value every time — a keyed hash of it —
 * so a conversation's history reads the same turn after turn and a vendor's
 * cache still matches. The values are held in memory only, by placeholder, as
 * requests bring them; a restart loses nothing, since the next request brings
 * them again.
 *
 * A value masked once is masked wherever a request has it, whatever words are
 * around it: the vendor writes about a placeholder in words no rule knows
 * ("the password is {{SECRET_…}}"), the agent sends that text back with the
 * value, and no rule matches it there. That is the `known` index below.
 */
import { createHmac, randomBytes, createHash } from 'node:crypto';
import type { Hit, Options } from './types.js';
import { ByKnown } from './types.js';
import { ALNUM, DIGITS, containsAny, trimCutset } from './validators.js';
import { categoryOn, kindCats } from './rules.js';
import type { Span } from './types.js';

interface KnownValue {
  v: string;
  p: string;
  kind: string;
}

interface StoredValue {
  value: string;
  kind: string;
}

/** The placeholders made so far: placeholder → value and kind. */
const values = new Map<string, StoredValue>();
/** The kinds of values, for the streaming tail check. */
const kinds = new Set<string>();
/** Made-up keys (Options.Shape) in values, with their kinds. */
const shapes = new Map<string, string>();

/** Bounded by maxValues; past it the oldest half is let go. */
const MAX_VALUES = 200_000;

/** The shortest value matched as known. */
const MIN_KNOWN = 8;

/** 2^20 bits, as Go's [1<<14]uint64: a bit for the first four bytes of each known value. */
const knownBits = new Uint32Array(1 << 15);
const known = new Map<string, KnownValue[]>();

let keyOf: Buffer | null = null;

/** Choose the key placeholders are made from (the same key across restarts). */
export function setPlaceholderKey(key: Uint8Array): void {
  if (key.length < 32) throw new Error('a placeholder key is 32 bytes');
  keyOf = Buffer.from(key.subarray(0, 32));
}

/** The key, made once. */
function key(): Buffer {
  if (!keyOf) keyOf = randomBytes(32);
  return keyOf;
}

/** The key, never null (created on first use). */
export function signingKey(): Buffer {
  return key();
}

/** The key, or null while none was chosen (for persisting it). */
export function placeholderKey(): Buffer | null {
  return keyOf;
}

const B32 = 'abcdefghijklmnopqrstuvwxyz234567';

/** Base32 (RFC 4648, no padding), lower case. */
function base32(bytes: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

/** The placeholder v of kind goes as, made and not remembered. */
export function tag(kind: string, v: string): string {
  const mac = createHmac('sha256', key()).update(`${kind}\0${v}`).digest();
  return `{{${kind}_${base32(mac).slice(0, 8)}}}`;
}

function makeRoom(): void {
  if (values.size < MAX_VALUES) return;
  const drop = Math.floor(MAX_VALUES / 2);
  let n = 0;
  for (const k of values.keys()) {
    values.delete(k);
    shapes.delete(k);
    n += 1;
    if (n >= drop) break;
  }
  reindexKnown();
}

/** Remember v under its placeholder and return the placeholder. */
export function placeholder(kind: string, v: string): string {
  const p = tag(kind, v);
  if (!values.has(p)) {
    makeRoom();
    values.set(p, { value: v, kind });
    kinds.add(kind);
    addKnown(p, v);
  }
  return p;
}

/** The value behind placeholder p, while this process remembers it. */
export function valueOf(p: string): string | undefined {
  return values.get(p)?.value;
}

/** Is p a placeholder (or made-up key) this process made? */
export function hasPlaceholder(p: string): boolean {
  return values.has(p);
}

/** The kinds placeholders have been made of (for the streaming tail check). */
export function knownKinds(): Set<string> {
  return kinds;
}

/** The made-up keys and their kinds (for the streaming tail check). */
export function shapeEntries(): Map<string, StoredValue> {
  return values;
}

export function shapeKind(f: string): string | undefined {
  return shapes.get(f);
}

export function setShape(f: string, kind: string, v: string): boolean {
  shapes.set(f, kind);
  values.set(f, { value: v, kind });
  kinds.add(kind);
  addKnown(f, v);
  return true;
}

/** Has a made-up key been made for f, and what does it stand for? */
export function shapeState(f: string): { taken: boolean; value?: string } {
  const got = values.get(f);
  return got ? { taken: true, value: got.value } : { taken: false };
}

export function hasShapes(): boolean {
  return shapes.size > 0;
}

export function shapeList(): string[] {
  return [...shapes.keys()];
}

/**
 * Hint is as much of v as may be kept where v itself may not be: its first
 * character (the first few of a key's, which name its kind: sk-, ghp_) and how
 * many characters it has.
 */
export function hint(kind: string, v: string): { head: string; len: number } {
  const chars = [...v];
  const n = chars.length;
  if (n < 2) return { head: '', len: n };
  let k = 1;
  if (!kindCats[kind] && kind !== 'TERM' && n >= 16) {
    k = 0;
    for (const c of chars) {
      if (k >= 4 || !'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_'.includes(c)) break;
      k += 1;
      if (c === '-' || c === '_') break;
    }
    k = Math.max(k, 1);
  }
  return { head: chars.slice(0, k).join(''), len: n };
}

/** The kind in a placeholder: SECRET of {{SECRET_abcdefgh}}, or a made-up key's. */
function kindOf(p: string): string {
  const shaped = shapes.get(p);
  if (shaped) return shaped;
  const i = p.lastIndexOf('_');
  if (i > 2) return p.slice(2, i);
  return '';
}

function gram(s: string, i: number): number {
  const g = (
    s.charCodeAt(i)
    | (s.charCodeAt(i + 1) << 8)
    | (s.charCodeAt(i + 2) << 16)
    | (s.charCodeAt(i + 3) << 24)
  ) >>> 0;
  return Math.imul(g, 2654435761) >>> 12 & 0xfffff; // 20 bits
}

function addKnown(p: string, v: string): void {
  const kind = kindOf(p);
  if (kind === 'TERM' || v.length < MIN_KNOWN) return;
  const head = v.slice(0, MIN_KNOWN);
  const bucket = known.get(head);
  if (bucket) {
    for (let i = 0; i < bucket.length; i += 1) {
      if (bucket[i].v === v) {
        if (p < bucket[i].p) {
          bucket[i] = { v, p, kind };
          knownGen += 1;
        }
        return;
      }
    }
    bucket.push({ v, p, kind });
  } else {
    known.set(head, [{ v, p, kind }]);
  }
  const g = gram(v, 0);
  knownBits[g >>> 5] |= 1 << (g & 31);
  knownGen += 1;
}

/** Changes whenever the known values do. */
let knownGen = 0;

export function knownGeneration(): number {
  return knownGen;
}

/** Make the known index again from values, after some were let go. */
function reindexKnown(): void {
  known.clear();
  knownBits.fill(0);
  knownGen += 1;
  for (const [p, got] of values) addKnown(p, got.value);
}

/**
 * Covers a known value of kind: a personal one when one of its categories is
 * on, any other when o masks secrets.
 */
function coversKind(o: Options, kind: string): boolean {
  const cats = kindCats[kind];
  if (!cats) return o.secrets;
  return cats.some((c) => covers(o, c));
}

/** Does o mask what a rule of category cat finds? */
export function covers(o: Options, cat: string): boolean {
  if (cat === '') return o.secrets;
  if (cat === 'personal') return o.personal;
  if (!o.personal) return false;
  const chosen = o.kinds?.[cat];
  if (chosen !== undefined) return chosen;
  return categoryOn[cat] ?? false;
}

/** Where s[a:b] is the known value itself, not a piece of a longer one. */
function standsAlone(kind: string, s: string, a: number, b: number): boolean {
  const before = a > 0 ? s[a - 1] : '';
  const after = b < s.length ? s[b] : '';
  const is = (c: string, set: string) => c !== '' && set.includes(c);
  switch (kind) {
    case 'PHONE':
    case 'BANK_CARD':
      return !is(before, DIGITS) && !is(after, DIGITS);
    case 'ID_CARD':
    case 'IBAN':
    case 'SSN':
    case 'PASSPORT':
    case 'SERIAL':
      return !is(before, ALNUM) && !is(after, ALNUM);
    case 'IP':
    case 'MAC':
      if (is(before, ALNUM + '.:') || is(after, ALNUM + ':')) return false;
      return after !== '.' || b + 1 >= s.length || !is(s[b + 1], DIGITS);
    case 'EMAIL':
      if (is(before, ALNUM + '._%+-') || is(after, ALNUM + '_%+')) return false;
      return after !== '.' && after !== '-' || b + 1 >= s.length || !is(s[b + 1], ALNUM);
    default:
      return !(is(before, ALNUM) && is(s[a], ALNUM)) && !(is(after, ALNUM) && is(s[b - 1], ALNUM));
  }
}

/** Where s has a known value o masks; where two start at the same place, the longer. */
export function knownSpans(s: string, o: Options): Span[] {
  if ((!o.secrets && !o.personal) || s.length < MIN_KNOWN) return [];
  if (known.size === 0) return [];
  const out: Span[] = [];
  for (let i = 0; i + MIN_KNOWN <= s.length; i += 1) {
    const g = gram(s, i);
    if ((knownBits[g >>> 5] & (1 << (g & 31))) === 0) continue;
    let best: KnownValue | null = null;
    for (const k of known.get(s.slice(i, i + MIN_KNOWN)) ?? []) {
      if (!coversKind(o, k.kind)) continue;
      if ((best && k.v.length <= best.v.length) || !s.startsWith(k.v, i) || !standsAlone(k.kind, s, i, i + k.v.length)) {
        continue;
      }
      best = k;
    }
    if (best) {
      out.push({ start: i, end: i + best.v.length, kind: best.kind, by: ByKnown });
      i += best.v.length - 1;
    }
  }
  return out;
}

/**
 * A text sent to a vendor goes again as it went: the known values found in it
 * the first time are the ones masked in it from then on (a value that became
 * known since is masked in new text only) — otherwise a vendor's prompt cache
 * prefix breaks at its first block on every turn.
 */
const SENT_ENTRIES = 1 << 16;

let sentCur = new Map<string, Span[]>();
let sentOld = new Map<string, Span[]>();

function sentKey(s: string, o: Options): string {
  const h = createHash('sha256');
  h.update(`${o.secrets}\0${o.personal}\0`);
  const kindsList = Object.entries(o.kinds ?? {}).map(([k, on]) => `${k}=${on}`).sort();
  h.update(`${kindsList.join(',')}\0`);
  h.update(s);
  return h.digest('hex');
}

function sentAdd(k: string, sp: Span[]): void {
  if (sentCur.size >= SENT_ENTRIES) {
    sentOld = sentCur;
    sentCur = new Map();
  }
  sentCur.set(k, sp);
}

export function sentKnownSpans(s: string, o: Options): Span[] {
  if ((!o.secrets && !o.personal) || s.length < MIN_KNOWN) return [];
  const k = sentKey(s, o);
  let sp = sentCur.get(k);
  if (!sp) {
    const old = sentOld.get(k);
    if (old) {
      sentAdd(k, old);
      sp = old;
    }
  }
  if (sp) return sp.map((x) => ({ ...x }));
  sp = knownSpans(s, o);
  sentAdd(k, sp.map((x) => ({ ...x })));
  return sp;
}

/** Forget every text sent (tests start from nothing). */
export function resetSent(): void {
  sentCur = new Map();
  sentOld = new Map();
}

/** Let go of every value masked so far (tests start from nothing). */
export function forget(): void {
  values.clear();
  shapes.clear();
  kinds.clear();
  reindexKnown();
  resetSent();
}

/** Test/settings helpers: how many values are held. */
export function heldValues(): number {
  return values.size;
}

/** How many placeholders this process remembers. */
export function valuesSize(): number {
  return values.size;
}

/** Make the hit for a value, for Options.seen. */
export function makeHit(kind: string, by: string, action: '', placeholderText: string, head: string, len: number): Hit {
  return { kind, by, placeholder: placeholderText, action, head, len };
}

/** `containsAny`, re-exported so the engine keeps one import. */
export { containsAny, trimCutset };
