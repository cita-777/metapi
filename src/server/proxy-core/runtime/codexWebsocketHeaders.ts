import { getRawStringHeader } from '../../shared/headers.js';
import { config } from '../../config.js';
import type { ClientRequest } from 'node:http';

// ws 已为本次连接生成密钥、目标 Host 和扩展协商字段。只调顺序和大小写，不复制任何下游值。
export function finishWebsocketHandshake(request: ClientRequest, order: string[]) {
  const fields = request.getHeaders();
  for (const name of Object.keys(fields)) request.removeHeader(name);
  for (const name of order) {
    const key = name.toLowerCase();
    const value = fields[key];
    if (value !== undefined) {
      request.setHeader(name, value);
      delete fields[key];
    }
  }
  for (const [name, value] of Object.entries(fields)) {
    if (value !== undefined) request.setHeader(name, value);
  }
  request.end();
}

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
