/**
 * Put the values back: Restore, and the streaming tail checks that keep a
 * placeholder split between two events whole.
 *
 * A model doesn't always write a placeholder back as it was given: it writes
 * {{ PHONE_b5puzbfv }} as a template has it, drops a brace, or changes the case.
 * Any of those is put back too when what is left names a placeholder this
 * process made: its kind and the 8 of its hash.
 */
import { MAX_KIND } from './userRules.js';
import { knownKinds, valueOf, valuesSize } from './store.js';
import { restoreShapes, shapeTail } from './shape.js';

/** A placeholder as Mask writes it, without its braces. */
const PLACEHOLDER_BODY = /[A-Za-z][A-Za-z0-9_]*_[A-Za-z2-7]{8}/g;

/** Put the values back in s (escaped: s is JSON text of its own, a tool call's arguments). */
export function Restore(s: string, escaped = false, put?: Map<string, number>): string {
  return restore(s, escaped, put ?? null);
}

export function restore(s: string, escaped: boolean, put: Map<string, number> | null): string {
  if (valuesSize() === 0) return s;
  s = restoreShapes(s, put);
  if (!s.includes('_')) return s;
  let out = '';
  let last = 0;
  for (const m of s.matchAll(PLACEHOLDER_BODY)) {
    let a = m.index ?? 0;
    let z = a + m[0].length;
    if (a < last) continue;
    if ((a > 0 && isWordByte(s[a - 1])) || (z < s.length && isWordByte(s[z]))) continue;
    const p = canonical(m[0]);
    const v = valueOf(p);
    if (v === undefined) continue;
    const widened = braces(s, a, z);
    a = widened.a;
    z = widened.z;
    if (a < last) continue;
    if (put) put.set(p, (put.get(p) ?? 0) + 1);
    out += s.slice(last, a);
    out += escaped ? jsonEscape(v) : v;
    last = z;
  }
  if (last === 0) return s;
  out += s.slice(last);
  return out;
}

/** The placeholder Mask wrote for body, whatever its case. */
function canonical(body: string): string {
  const cut = body.length - 8;
  return `{{${body.slice(0, cut).toUpperCase()}${body.slice(cut).toLowerCase()}}}`;
}

function isWordByte(c: string): boolean {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c === '_';
}

/**
 * Widen s[a:z], a placeholder's body, over the braces the model wrote around
 * it and the spaces inside them: both, one dropped, or just {{ or }}.
 */
function braces(s: string, a: number, z: number): { a: number; z: number } {
  let la = a;
  let l = 0;
  while (la > 0 && (s[la - 1] === ' ' || s[la - 1] === '\t')) la -= 1;
  while (l < 2 && la > 0 && s[la - 1] === '{') {
    la -= 1;
    l += 1;
  }
  let rz = z;
  let r = 0;
  while (rz < s.length && (s[rz] === ' ' || s[rz] === '\t')) rz += 1;
  while (r < 2 && rz < s.length && s[rz] === '}') {
    rz += 1;
    r += 1;
  }
  if (l === 2 || (l === 1 && r >= 1)) a = la;
  if (r === 2 || (r === 1 && l >= 1)) z = rz;
  return { a, z };
}

/** The longest placeholder Mask writes: {{ + kind + _ + 8 + }}. */
const MAX_PLACEHOLDER = 2 + MAX_KIND + 1 + 8 + 2;

/**
 * How much of the end of s may be the start of a placeholder the next piece of
 * a stream finishes, in any of the ways Restore takes one back.
 */
export function partialTail(s: string): number {
  const braced = braceTail(s);
  if (braced > 0) return braced;
  return Math.max(wordTail(s), shapeTail(s));
}

/** A tail from {, or {{, on: spaces, a placeholder's body or the start of one. */
function braceTail(s: string): number {
  let i = s.lastIndexOf('{');
  if (i < 0) return 0;
  if (i > 0 && s[i - 1] === '{') i -= 1;
  const t = s.slice(i);
  if (t.length >= MAX_PLACEHOLDER + 4 || t.includes('}}')) return 0;
  const bodyPart = t.replace(/^\{+/, '').replace(/^[ \t]+/, '');
  if (bodyPart === '') return t.length;
  const c = bodyPart[0];
  if (!(/[A-Za-z]/.test(c))) return 0;
  let j = 0;
  while (j < bodyPart.length && isWordByte(bodyPart[j])) j += 1;
  const rest = bodyPart.slice(j).replace(/^[ \t]+/, '');
  if (rest !== '' && rest !== '}') return 0;
  if (j < bodyPart.length) {
    const m = bodyPart.slice(0, j).match(PLACEHOLDER_BODY);
    if (!m || m[0] !== bodyPart.slice(0, j)) return 0; // a space or a brace after something that is no placeholder
  }
  return t.length;
}

/**
 * The last word of s, where it may be a placeholder's body as a model writes
 * one without braces: the start of one of the kinds this process has made
 * placeholders of, up to the 8 of its hash.
 */
function wordTail(s: string): number {
  let i = s.length;
  while (i > 0 && isWordByte(s[i - 1])) i -= 1;
  const w = s.slice(i);
  if (w === '' || w.length > MAX_KIND + 9 || !(w[0] >= 'A' && w[0] <= 'Z')) return 0;
  const u = w.toUpperCase();
  for (const kind of knownKinds()) {
    const k = `${kind}_`;
    if (k.startsWith(u)) return w.length;
    if (u.startsWith(k) && u.length - k.length <= 8
      && u.slice(k.length).toLowerCase().replace(/[abcdefghijklmnopqrstuvwxyz234567]/g, '') === '') {
      return w.length;
    }
  }
  return 0;
}

/** s as it goes between the quotes of a JSON string. */
export function jsonEscape(s: string): string {
  return JSON.stringify(s).slice(1, -1);
}
