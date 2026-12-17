/**
 * Put the values back in an SSE stream, event by event, as it comes.
 *
 * A placeholder a stream splits between two events — {{API_ in one text delta,
 * KEY_k3v9x2mq}} in the next — is put back whole: an event whose text ends in
 * what may be the start of one is held until the next, and if that one goes on
 * with the same text the start moves over to it. Nothing is added or dropped,
 * so the text the agent puts together is the same.
 *
 * A port of Magpie's `redact.Writer` (writer.go), the SSE-event half: the
 * caller owns the HTTP response and hands the chunks it would have written.
 */
import { Restore } from './restore.js';
import { partialTail } from './restore.js';
import { asJSON, keep, walk } from './json.js';
import { hasShapesIn } from './shape.js';

interface Held {
  ctx: string;
  path: string;
  tail: string;
  full: string;
  cut: string;
}

export interface StreamRestorer {
  /** Feed the next chunk; returns the text that is safe to send now. */
  push(chunk: string): string;
  /** Flush whatever is held (the stream ended). */
  finish(): string;
  /** How many places of each placeholder were put back, so far. */
  putCounts(): Map<string, number>;
}

/** How long the comment lines and blank lines at the start of b are. */
function commentLines(b: string): number {
  let n = 0;
  while (n < b.length && (b[n] === ':' || b[n] === '\n' || b[n] === '\r')) {
    const i = b.indexOf('\n', n);
    if (i < 0 || (b[n] === '\r' && i !== n + 1)) break;
    n = i + 1;
  }
  return n;
}

/** Where the first complete event in b ends, and the length of its blank line. */
function eventEnd(b: string): { i: number; n: number } {
  const i = b.indexOf('\n\n');
  const j = b.indexOf('\r\n\r\n');
  if (i < 0 && j < 0) return { i: -1, n: 0 };
  if (j >= 0 && (i < 0 || j < i)) return { i: j, n: 4 };
  return { i, n: 2 };
}

interface SplitEvent {
  ok: boolean;
  name: string;
  data: string;
  pre: string;
  post: string;
}

/** Find the one data line of an event that has JSON in it. */
function splitEvent(ev: string): SplitEvent {
  const lines = ev.split(/(?<=\n)/);
  let name = '';
  let at = -1;
  let off = 0;
  for (let i = 0; i < lines.length; i += 1) {
    const l = lines[i];
    const t = l.replace(/[\r\n]+$/, '');
    if (t.startsWith('event:')) {
      name = t.slice(6).trim();
    } else if (t.startsWith('data:')) {
      if (at >= 0) return { ok: false, name: '', data: '', pre: '', post: '' }; // data over more than one line
      at = i;
    }
    if (at < 0) off += l.length;
  }
  if (at < 0) return { ok: false, name: '', data: '', pre: '', post: '' };
  const l = lines[at];
  const t = l.replace(/[\r\n]+$/, '');
  const start = t.length > 5 && t[5] === ' ' ? 6 : 5;
  const d = t.slice(start);
  if (d.length === 0 || (d[0] !== '{' && d[0] !== '[')) {
    return { ok: false, name: '', data: '', pre: '', post: '' };
  }
  return { ok: true, name, data: d, pre: ev.slice(0, off + start), post: ev.slice(off + t.length) };
}

/** What says which text an event goes on with. */
function eventCtx(data: string): string {
  let b = '';
  walk(data, (path, _key, s) => {
    if (path === 'type' || path === 'item_id') b += `${path}=${s};`;
    return s;
  });
  for (const k of ['"index":', '"output_index":', '"content_index":']) {
    const i = data.indexOf(k);
    if (i >= 0) {
      let e = i + k.length;
      const j = e;
      while (e < data.length && ((data[e] >= '0' && data[e] <= '9') || data[e] === ' ')) e += 1;
      b += `${k}${data.slice(j, e)};`;
    }
  }
  return b;
}

function hasPath(data: string, path: string): boolean {
  let found = false;
  walk(data, (p, _key, s) => {
    if (p === path) found = true;
    return s;
  });
  return found;
}

export function createStreamRestorer(): StreamRestorer {
  let buf = '';
  let pending: Held | null = null;
  let done = false;
  const put = new Map<string, number>();

  const event = (ev: string): string => {
    const sp = splitEvent(ev);
    if (!sp.ok) {
      let o = '';
      if (pending) {
        o += pending.full;
        pending = null;
      }
      return o + Restore(ev, false, put);
    }
    const ctx = `${sp.name}|${eventCtx(sp.data)}`;
    let out = '';
    let carry = '';
    let at = '';
    if (pending) {
      if (pending.ctx === ctx && hasPath(sp.data, pending.path)) {
        out += pending.cut;
        carry = pending.tail;
        at = pending.path;
      } else {
        out += pending.full;
      }
      pending = null;
    }
    let typ = '';
    let tailPath = '';
    let tail = '';
    let cut = '';
    const restored = walk(sp.data, (path, key, s) => {
      if (path === 'type') typ = s;
      if (path === at) s = carry + s;
      if (keep(key, s)) return s;
      // the tail is looked for before anything is put back, so a placeholder
      // whose last brace is still to come isn't put back without it
      const n = partialTail(s);
      if (n > 0) {
        tailPath = path;
        tail = s.slice(s.length - n);
        cut = Restore(s.slice(0, s.length - n), asJSON(key, typ), put);
      }
      return Restore(s, asJSON(key, typ), put);
    }).out;
    const full = sp.pre + restored + sp.post;
    if (tail === '') return out + full;
    const cutData = walk(restored, (path, _key, s) => (path === tailPath ? cut : s)).out;
    pending = { ctx, path: tailPath, tail, full, cut: sp.pre + cutData + sp.post };
    return out;
  };

  return {
    push(chunk: string): string {
      buf += chunk;
      let out = '';
      for (;;) {
        const c = commentLines(buf);
        if (c > 0) {
          out += buf.slice(0, c);
          buf = buf.slice(c);
          continue;
        }
        const { i, n } = eventEnd(buf);
        if (i < 0) break;
        const ev = buf.slice(0, i + n);
        buf = buf.slice(i + n);
        out += event(ev);
      }
      return out;
    },
    finish(): string {
      if (done) return '';
      done = true;
      let out = '';
      if (pending) {
        out += pending.full;
        pending = null;
      }
      if (buf !== '') {
        out += Restore(buf, false, put);
        buf = '';
      }
      return out;
    },
    putCounts(): Map<string, number> {
      return put;
    },
  };
}

export { hasShapesIn };
