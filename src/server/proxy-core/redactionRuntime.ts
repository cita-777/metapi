/**
 * Privacy masking at the proxy: one session per downstream response.
 *
 * The engine (`shared/redaction`) knows how to swap values and restore them;
 * this module knows when to: only while Settings → Privacy asks for masking,
 * and not for a site marked "never mask" (the user's own relay). It also owns
 * the two ends the engine cannot: a request body on its way upstream, and a
 * response (whole or SSE) on its way back.
 *
 * HIT records the session saw are kept in order; the Insights › Redaction page
 * persists what it needs (kind, finder, hint, placeholder) through
 * `redactionRecords.ts`, never the value.
 */
import { config } from '../config.js';
import {
  MaskJSON, Restore, RestoreJSON, createStreamRestorer,
  optionsFromSettings, redactionWanted,
} from '../shared/redaction/index.js';
import type { Hit, Options, StreamRestorer } from '../shared/redaction/index.js';
import { recordRedaction } from '../services/redactionRecords.js';

/** Where/what a masked request was, for the Insights › Privacy masking record. */
export interface RedactionContext {
  downstreamPath?: string | null;
  modelRequested?: string | null;
  modelActual?: string | null;
  siteId?: number | null;
  siteName?: string | null;
  agent?: string | null;
  clientKind?: string | null;
}

/** Thrown when a kind the user set to block is found: the request is held back. */
export class RedactionBlockedError extends Error {
  readonly redactionBlocked = true;

  readonly kind: string;

  constructor(kind: string) {
    super(`privacy masking blocked a value of kind ${kind}`);
    this.name = 'RedactionBlockedError';
    this.kind = kind;
  }
}

export interface RedactionSession {
  /** The request body as it may go to the vendor; throws RedactionBlockedError for a blocked kind. */
  maskBody(body: unknown): unknown;
  /** A response string with the values put back. */
  restoreText(text: string): string;
  /** A response payload (a JSON value) with the values put back. */
  restoreBody(body: unknown): unknown;
  /** An SSE restorer for this response, or null when nothing was masked. */
  stream(): StreamRestorer;
  /** Every value found so far (never the values themselves). */
  hits(): Hit[];
}

/**
 * The session for a request to `site`, or null when masking is off or the site
 * is on the "never mask" list.
 */
export function createRedactionSession(
  site: { unredacted?: boolean | null } | null | undefined,
  context: RedactionContext = {},
): RedactionSession | null {
  const settings = config.redaction;
  if (!settings || !redactionWanted(settings)) return null;
  if (site?.unredacted === true) return null;

  const found: Hit[] = [];
  let options: Options;
  try {
    options = optionsFromSettings(settings, (hit) => found.push(hit));
  } catch (error) {
    // Masking is on but its configuration cannot be used (a bad rule, a broken
    // settings row): fail closed. The request is held back with the same 503 a
    // blocked kind gets — it is never sent upstream unmasked.
    console.warn('[redaction] masking settings unusable; failing closed', error);
    return {
      maskBody(): never {
        throw new RedactionBlockedError('engine');
      },
      restoreText: (text: string) => text,
      restoreBody: (body: unknown) => body,
      stream: () => createStreamRestorer(),
      hits: () => [],
    };
  }
  let restorer: StreamRestorer | null = null;
  let recorded = false;
  const record = (sentText: string | null, blocked: boolean) => {
    if (recorded && !blocked) return;
    recorded = true;
    void recordRedaction({
      hits: found,
      sentText,
      blocked,
      downstreamPath: context.downstreamPath ?? null,
      modelRequested: context.modelRequested ?? null,
      modelActual: context.modelActual ?? null,
      siteId: context.siteId ?? null,
      siteName: context.siteName ?? null,
      agent: context.agent ?? null,
      clientKind: context.clientKind ?? null,
    });
  };

  return {
    maskBody(body: unknown): unknown {
      let masked: { out: string };
      try {
        const text = typeof body === 'string' ? body : JSON.stringify(body);
        masked = MaskJSON(text, options);
      } catch (error) {
        // Same fail-closed rule: an engine error must never let the original
        // body out.
        console.warn('[redaction] engine failed while masking; failing closed', error);
        throw new RedactionBlockedError('engine');
      }
      const blocked = found.find((hit) => hit.action === 'block');
      record(masked.out, !!blocked);
      if (blocked) throw new RedactionBlockedError(blocked.kind);
      if (typeof body === 'string') return masked.out;
      try {
        return JSON.parse(masked.out) as unknown;
      } catch {
        // the engine only produces valid JSON for a body that was valid; keep it
        return masked.out;
      }
    },
    restoreText(text: string): string {
      return Restore(text, false);
    },
    restoreBody(body: unknown): unknown {
      if (typeof body === 'string') return RestoreJSON(body);
      try {
        return JSON.parse(RestoreJSON(JSON.stringify(body))) as unknown;
      } catch {
        return body;
      }
    },
    stream(): StreamRestorer {
      if (!restorer) restorer = createStreamRestorer();
      return restorer;
    },
    hits(): Hit[] {
      return [...found];
    },
  };
}
