import { FormData as UndiciFormData } from 'undici';
import { asRecordOrEmpty, asTrimmedString } from '../shared/values.js';
import type { FastifyInstance, FastifyRequest } from 'fastify';

const MULTIPART = /^multipart\/form-data(?:;.*)?$/i;

export function ensureMultipartBufferParser(app: FastifyInstance): void {
  if (app.hasContentTypeParser(MULTIPART)) return;
  app.addContentTypeParser(MULTIPART, { parseAs: 'buffer' }, (_request, body, done) => done(null, body));
}

export async function parseMultipartFormData(request: FastifyRequest): Promise<FormData | null> {
  const contentType = request.headers['content-type'];
  if (!contentType || !MULTIPART.test(contentType) || !(request.body instanceof Uint8Array)) return null;
  return new Response(new Blob([Buffer.from(request.body)]), {
    headers: { 'content-type': contentType },
  }).formData();
}

export async function readMediaRequest(request: FastifyRequest) {
  const form = await parseMultipartFormData(request);
  const body = form ? Object.fromEntries(form.entries()) : asRecordOrEmpty(request.body);
  const requestedModel = asTrimmedString(form ? form.get('model') : body.model);
  return { form, body, requestedModel };
}

export function formWithModel(form: FormData, model: string): UndiciFormData {
  const next = new UndiciFormData();
  for (const [key, value] of form) {
    if (key === 'model') next.append(key, model);
    else if (typeof value === 'string') next.append(key, value);
    else next.append(key, value, value.name || 'upload.bin');
  }
  if (!next.has('model')) next.append('model', model);
  return next;
}
