import { getRawStringHeader } from '../../shared/headers.js';
import { config } from '../../config.js';

export function buildCodexWebsocketHandshakeHeaders(headers: Record<string, string>): Record<string, string> {
  const next = { ...headers };
  const websocketBeta = config.codexResponsesWebsocketBeta;
  const openAiBeta = getRawStringHeader(next, 'openai-beta').trim();
  if (!openAiBeta) {
    next['OpenAI-Beta'] = websocketBeta;
    return next;
  }
  if (!openAiBeta.includes('responses_websockets=')) {
    next['OpenAI-Beta'] = `${openAiBeta},${websocketBeta}`;
  }
  return next;
}

export function buildCodexWebsocketRequestBody(body: Record<string, unknown>): Record<string, unknown> {
  return {
    type: 'response.create',
    ...body,
  };
}

export function toCodexWebsocketUrl(requestUrl: string): string {
  const parsed = new URL(requestUrl);
  if (parsed.protocol === 'https:') parsed.protocol = 'wss:';
  if (parsed.protocol === 'http:') parsed.protocol = 'ws:';
  return parsed.toString();
}
