import { on, once } from 'node:events';
import { onTestFinished, TestRunner, vi } from 'vitest';
import WebSocket from 'ws';
import { z } from 'zod';
import * as websocketSurface from '../proxy-core/surfaces/responsesWebsocketSurface.js';

export const messageBody = z.record(z.string(), z.unknown());
const frameSchema = z.looseObject({
  type: z.string(),
  response: messageBody.optional(),
});
type Frame = z.infer<typeof frameSchema>;

export function isTurnTerminal(frame: Frame) {
  return ['response.completed', 'response.failed', 'response.incomplete', 'error'].includes(frame.type);
}

export async function waitForSocketMessageMatching(socket: WebSocket, match: (message: Frame) => boolean) {
  const [message] = await waitForSocketMessages(socket, 1, { match });
  return message;
}

export async function waitForSocketMessages(
  socket: WebSocket,
  count: number,
  { match, signal = TestRunner.getCurrentTest()?.context.signal }: {
    match?: (message: Frame) => boolean;
    signal?: AbortSignal;
  } = {},
) {
  if (socket.readyState !== WebSocket.OPEN) throw new Error('WebSocket is not open');
  const messages: Frame[] = [];
  for await (const [payload] of on(socket, 'message', { close: ['close'], signal })) {
    const message = frameSchema.parse(JSON.parse(String(payload)));
    if (match && !match(message)) continue;
    messages.push(message);
    if (messages.length === count) return messages;
  }
  throw new Error(`WebSocket closed after ${messages.length} of ${count} expected messages`);
}

// 只在握手期间观察真实处理器。客户端关闭时，内部 HTTP 请求可能仍在记账和绑定通道。
export async function waitForResponseSocketOpen(socket: WebSocket) {
  using connections = vi.spyOn(websocketSurface, 'handleResponsesWebsocketConnection');
  await once(socket, 'open');
  const settled = Promise.allSettled(connections.mock.results.map(({ value }) => value));
  onTestFinished(async () => {
    if (socket.readyState === WebSocket.OPEN) socket.close();
    await settled;
  });
}

export async function sendResponseTurn(socket: WebSocket, model: string, text = 'ping', previousResponseId?: string) {
  const body = JSON.stringify({
    type: 'response.create', model, previous_response_id: previousResponseId, input: [{ role: 'user', content: text }],
  });
  // 先订阅再发，发送失败和连接中断都由本次等待接收。
  const [terminal] = await Promise.all([
    waitForSocketMessageMatching(socket, isTurnTerminal),
    new Promise<void>((resolve, reject) => {
      socket.send(body, (error) => error ? reject(error) : resolve());
    }),
  ]);
  return terminal;
}
