/**
 * Settings → Privacy → "try it" preview.
 *
 * Shows what a piece of text would become with the current masking settings
 * and what would be found — without remembering any value, so a preview never
 * puts a placeholder into the restore map and never changes a later request.
 * Only the hint (kind, finder, head, length) is sent back, never the value.
 */
import type { FastifyInstance } from 'fastify';
import { config } from '../../config.js';
import {
  Preview, normalizeRedactionSettings, optionsFromSettings,
} from '../../shared/redaction/index.js';
import type { Hit } from '../../shared/redaction/index.js';

export function registerSettingsRedactionRoutes(app: FastifyInstance): void {
  app.post<{ Body: unknown }>('/api/settings/redaction/preview', async (request, reply) => {
    const body = (request.body ?? {}) as Record<string, unknown>;
    if (typeof body.text !== 'string') {
      return reply.code(400).send({ success: false, message: 'text is required' });
    }
    let settings = config.redaction;
    if (body.settings !== undefined) {
      try {
        settings = normalizeRedactionSettings(body.settings);
      } catch (error) {
        return reply.code(400).send({
          success: false,
          message: error instanceof Error ? error.message : String(error),
        });
      }
    }
    const hits: Hit[] = [];
    const out = Preview(body.text, optionsFromSettings(settings, (hit) => hits.push(hit)));
    return {
      success: true,
      out,
      hits: hits.map((h) => ({
        kind: h.kind,
        by: h.by,
        action: h.action,
        placeholder: h.placeholder,
        head: h.head,
        len: h.len,
      })),
    };
  });
}
