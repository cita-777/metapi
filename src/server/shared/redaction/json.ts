/**
 * The JSON side of masking: walk a request body string by string, leaving
 * everything else byte for byte (key order, spacing, number text), and mask
 * only what a vendor reads as the agent's words.
 *
 * Kept as written: ids and names the vendor matches against another (a tool
 * call's id against its result, a `type`, `role`, `name`, `namespace`), what is
 * sealed or encoded (a thinking block's signature, encrypted reasoning, an
 * image's data: URL), and what the agent defines as structure (tool schemas,
 * response_format, reasoning settings) — only a description in those is masked.
 * A tool call's arguments are the tool's own keys, so nothing there counts as
 * kept but a data: value.
 */
import type { Options } from './types.js';
import { apply, mask, Mask, putFor } from './engine.js';
import { restore, jsonEscape } from './restore.js';
import { sentKnownSpans } from './store.js';
import { hasShapesIn } from './shape.js';

/** Keys whose strings are left alone. */
const KEPT: Record<string, boolean> = {
  signature: true, encrypted_content: true, data: true, thoughtSignature: true, thought_signature: true,
  model: true, id: true, tool_use_id: true, call_id: true, item_id: true, type: true, role: true,
  name: true, namespace: true, server_label: true, server_name: true, previous_response_id: true, prompt_cache_key: true, media_type: true, mime_type: true,
  mimeType: true, url: true, image_url: true, file_id: true, reasoning_effort: true, effort: true,
  stop_reason: true, finish_reason: true, status: true, object: true, event: true,
};

export function keep(key: string, s: string): boolean {
  return KEPT[key] === true || s.startsWith('data:');
}

/** The keys of what a vendor seals content beside it with. */
const SIGNATURE_KEYS = ['signature', 'thoughtSignature', 'thought_signature', 'encrypted_content'];

/** The request's own keys whose values the agent defines for the vendor to read as structure. */
const DEF_KEYS = [
  'tools', 'tool_choice', 'functions', 'function_call', 'toolConfig', 'tool_config',
  'response_format', 'text', 'reasoning', 'include', 'output_format', 'output_config',
  'generationConfig', 'generation_config', 'stream_options', 'client_metadata',
];

/** The Responses input items that carry tools. */
const DEF_ITEMS = new Set(['additional_tools', 'tool_search_output']);

/** A key that holds an identifier the vendor matches against another. */
function isID(key: string): boolean {
  return key === 'id' || key === 'ids' || key.endsWith('_id') || key.endsWith('_ids')
    || key.endsWith('Id') || key.endsWith('Ids');
}

/** Is path in one of the objects at roots? */
function under(path: string, roots: string[]): boolean {
  for (const r of roots) {
    if (r === '' || path === r || path.startsWith(`${r}.`)) return true;
  }
  return false;
}

function keepIn(path: string, key: string, s: string, args: string[], defs: string[]): boolean {
  if (s.startsWith('data:')) return true;
  if (under(path, args)) return false;
  if (under(path, defs)) return key !== 'description';
  return KEPT[key] === true || isID(key);
}

// ---- walking a JSON text ---------------------------------------------------------

export interface WalkResult {
  out: string;
  ok: boolean;
  changed: boolean;
}

/**
 * Walk calls fn with every string value in the JSON document b: its path (keys
 * and indexes joined by dots), the key it is under, and the string; writes what
 * fn returns in its place. Everything else is kept as written.
 */
export function walk(b: string, fn: (path: string, key: string, s: string) => string): WalkResult {
  const w = new Walker(b, fn);
  const r = w.value(w.ws(0), '', '');
  if (!r.ok) return { out: b, ok: false, changed: false };
  if (w.ws(r.i) !== b.length) return { out: b, ok: false, changed: false };
  if (!w.changed) return { out: b, ok: true, changed: false };
  return { out: w.out + b.slice(w.last), ok: true, changed: true };
}

class Walker {
  last = 0;

  out = '';

  changed = false;

  constructor(private readonly input: string, private readonly fn: (path: string, key: string, s: string) => string) {}

  ws(i: number): number {
    while (i < this.input.length && ' \t\n\r'.includes(this.input[i])) i += 1;
    return i;
  }

  private str(i: number): { end: number; escaped: boolean; ok: boolean } {
    let escaped = false;
    for (let j = i + 1; j < this.input.length; j += 1) {
      const c = this.input[j];
      if (c === '\\') {
        escaped = true;
        j += 1;
      } else if (c === '"') {
        return { end: j + 1, escaped, ok: true };
      }
    }
    return { end: 0, escaped: false, ok: false };
  }

  value(i: number, path: string, key: string): { i: number; ok: boolean } {
    if (i >= this.input.length) return { i, ok: false };
    const c = this.input[i];
    if (c === '{') {
      i = this.ws(i + 1);
      if (i < this.input.length && this.input[i] === '}') return { i: i + 1, ok: true };
      for (;;) {
        if (i >= this.input.length || this.input[i] !== '"') return { i, ok: false };
        const head = this.str(i);
        if (!head.ok) return { i, ok: false };
        let k = this.input.slice(i + 1, head.end - 1);
        if (head.escaped) {
          try {
            k = JSON.parse(this.input.slice(i, head.end)) as string;
          } catch {
            return { i, ok: false };
          }
        }
        i = this.ws(head.end);
        if (i >= this.input.length || this.input[i] !== ':') return { i, ok: false };
        const child = this.value(this.ws(i + 1), join(path, k), k);
        if (!child.ok) return child;
        i = this.ws(child.i);
        if (i < this.input.length && this.input[i] === ',') {
          i = this.ws(i + 1);
          continue;
        }
        if (i < this.input.length && this.input[i] === '}') return { i: i + 1, ok: true };
        return { i, ok: false };
      }
    }
    if (c === '[') {
      i = this.ws(i + 1);
      if (i < this.input.length && this.input[i] === ']') return { i: i + 1, ok: true };
      for (let n = 0; ; n += 1) {
        const child = this.value(i, join(path, String(n)), key);
        if (!child.ok) return child;
        i = this.ws(child.i);
        if (i < this.input.length && this.input[i] === ',') {
          i = this.ws(i + 1);
          continue;
        }
        if (i < this.input.length && this.input[i] === ']') return { i: i + 1, ok: true };
        return { i, ok: false };
      }
    }
    if (c === '"') {
      const head = this.str(i);
      if (!head.ok) return { i, ok: false };
      let s = this.input.slice(i + 1, head.end - 1);
      if (head.escaped) {
        try {
          s = JSON.parse(this.input.slice(i, head.end)) as string;
        } catch {
          return { i, ok: false };
        }
      }
      const t = this.fn(path, key, s);
      if (t !== s) {
        this.changed = true;
        this.out += this.input.slice(this.last, i);
        this.out += `"${jsonEscape(t)}"`;
        this.last = head.end;
      }
      return { i: head.end, ok: true };
    }
    let j = i;
    while (j < this.input.length && !',]} \t\r\n'.includes(this.input[j])) j += 1;
    if (j === i) return { i, ok: false };
    return { i: j, ok: true };
  }

}

function join(path: string, k: string): string {
  return path === '' ? k : `${path}.${k}`;
}

// ---- what is sealed or defined ----------------------------------------------------

interface Scan {
  signed: string[];
  args: string[];
  defs: string[];
}

function sealed(x: Record<string, unknown>): boolean {
  const t = typeof x.type === 'string' ? x.type : '';
  for (const k of SIGNATURE_KEYS) {
    const v = x[k];
    if (typeof v !== 'string' || v === '') continue;
    if (k === 'thoughtSignature' || k === 'thought_signature'
      || t === 'thinking' || t === 'reasoning' || t.startsWith('reasoning.')) return true;
  }
  return false;
}

function definitions(v: unknown): string[] {
  const m = v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null;
  if (!m) return [];
  const defs: string[] = [];
  for (const k of DEF_KEYS) {
    if (!(k in m)) continue;
    if (k === 'text') {
      // Responses' text is the output's settings; a prompt's text is a string
      const isMap = typeof m[k] === 'object' && m[k] !== null && !Array.isArray(m[k]);
      if (!isMap) continue;
    }
    defs.push(k);
  }
  const items = Array.isArray(m.input) ? m.input : [];
  for (let i = 0; i < items.length; i += 1) {
    const it = items[i];
    if (it && typeof it === 'object' && !Array.isArray(it)) {
      const t = (it as Record<string, unknown>).type;
      if (typeof t === 'string' && DEF_ITEMS.has(t)) {
        defs.push(join(join('input', String(i)), 'tools'));
      }
    }
  }
  return defs;
}

/** Find the objects a vendor sealed (signed) and a tool call's arguments (args). */
function scan(body: string): Scan {
  let found = false;
  for (const k of [...SIGNATURE_KEYS, 'tool_use', 'functionCall', 'function_call']) {
    if (body.includes(`"${k}"`)) {
      found = true;
      break;
    }
  }
  if (!found) {
    for (const k of DEF_KEYS) {
      if (body.includes(`"${k}"`)) {
        found = true;
        break;
      }
    }
  }
  if (!found) return { signed: [], args: [], defs: [] };
  let v: unknown;
  try {
    v = JSON.parse(body);
  } catch {
    return { signed: [], args: [], defs: [] };
  }
  const signed: string[] = [];
  const args: string[] = [];
  const defs = definitions(v);
  const visit = (path: string, key: string, node: unknown): void => {
    if (Array.isArray(node)) {
      node.forEach((c, i) => visit(join(path, String(i)), key, c));
      return;
    }
    if (!node || typeof node !== 'object') return;
    const x = node as Record<string, unknown>;
    if (sealed(x)) {
      signed.push(path);
      return;
    }
    const t = typeof x.type === 'string' ? x.type : '';
    for (const [k, c] of Object.entries(x)) {
      if ((k === 'input' && (t === 'tool_use' || t === 'server_tool_use'))
        || (k === 'args' && (key === 'functionCall' || key === 'function_call'))) {
        args.push(join(path, k));
        continue;
      }
      visit(join(path, k), k, c);
    }
  };
  visit('', '', v);
  return { signed, args, defs };
}

// ---- MaskJSON / RestoreJSON -------------------------------------------------------

/**
 * Mask the strings of a request body, and say how many values it masked. A
 * body that isn't JSON is masked as text.
 */
export function MaskJSON(body: string, o: Options): { out: string; n: number } {
  const opts: Options = { ...o, sent: true };
  const { signed, args, defs } = scan(body);
  const masked = (path: string, key: string, s: string): boolean => (
    !keepIn(path, key, s, args, defs) && (signed.length === 0 || !under(path, signed))
  );
  let total = 0;
  const seen: string[] = [];
  const put = (kind: string, v: string): string => {
    const p = putFor(opts)(kind, v);
    seen.push(v, p);
    return p;
  };
  const walked = walk(body, (path, key, s) => {
    if (!masked(path, key, s)) return s;
    const r = mask(s, opts, put, asJSON(key, ''));
    total += r.n;
    return r.out;
  });
  if (!walked.ok) {
    const r = Mask(body, opts);
    return { out: r.out, n: r.n };
  }
  if (signed.length === 0) return { out: walked.out, n: total };
  const remask = seen.length > 0 ? replacerOf(seen) : null;
  const out2 = walk(walked.out, (path, key, s) => {
    if (keepIn(path, key, s, args, defs) || !under(path, signed)) return s;
    let t = s;
    if (remask) {
      const next = remask(t);
      if (next !== t) {
        t = next;
        total += 1;
      }
    }
    const knownOpts: Options = {
      secrets: opts.secrets, personal: false, words: [], wordsAnyCase: false, rules: [], kinds: {}, shape: opts.shape, actions: {}, allow: [],
    };
    const r = apply(t, sentKnownSpans(t, knownOpts), putFor(opts), opts);
    total += r.n;
    return r.out;
  });
  return { out: out2.out, n: total };
}

/** Swaps each value of pairs (value, placeholder, …) for its placeholder, longest value first. */
function replacerOf(pairs: string[]): (s: string) => string {
  const ps: Array<{ v: string; p: string }> = [];
  const have = new Set<string>();
  for (let i = 0; i + 1 < pairs.length; i += 2) {
    if (!have.has(pairs[i])) {
      have.add(pairs[i]);
      ps.push({ v: pairs[i], p: pairs[i + 1] });
    }
  }
  ps.sort((a, b) => b.v.length - a.v.length);
  const map = new Map(ps.map((x) => [x.v, x.p]));
  const rx = new RegExp(ps.map((x) => x.v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'g');
  return (s) => s.replace(rx, (m) => map.get(m) ?? m);
}

/** Does a string under key hold JSON text of its own (a tool call's arguments)? */
export function asJSON(key: string, eventType: string): boolean {
  return key === 'arguments' || key === 'partial_json' || (key === 'delta' && eventType.includes('arguments'));
}

/** Put the values back in a response body. */
export function RestoreJSON(body: string, put?: Map<string, number>): string {
  if (!body.includes('{{') && !hasShapesIn(body)) return body;
  let typ = '';
  const walked = walk(body, (path, key, s) => {
    if (path === 'type') typ = s;
    return restore(s, asJSON(key, typ), put ?? null);
  });
  if (!walked.ok) return restore(body, false, put ?? null);
  return walked.out;
}
