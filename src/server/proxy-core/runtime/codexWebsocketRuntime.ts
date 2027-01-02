import { on } from 'node:events';
import { errorMessage } from '../../shared/errors.js';
import { asTrimmedString, isRecord, parseJsonSafe } from '../../shared/values.js';
import { asFiniteNumber } from '../../shared/numbers.js';
import { captureProxyUsage } from '../../services/proxyUsageParser.js';
import type { IncomingMessage } from 'node:http';
import WebSocket from 'ws';
import { awaitRequestOperation, combineRequestSignal } from '../logicalRequestLifecycle.js';
import { prepareResponsesContinuation, responsesRecoveryInput } from '../responsesContinuation.js';
import {
  isResponsesPreviousResponseNotFoundError,
  stripResponsesPreviousResponseId,
} from '../../transformers/openai/responses/continuation.js';
import {
  buildCodexWebsocketHandshakeHeaders,
  buildCodexWebsocketRequestBody,
  finishWebsocketHandshake,
  toCodexWebsocketUrl,
} from './codexWebsocketHeaders.js';
import {
  clearCodexSessionResponseId,
  rememberCodexSessionResponseId,
} from './codexSessionResponseStore.js';
import { createCodexWebsocketSessionStore } from './codexWebsocketSessionStore.js';
import type {
  CodexWebsocketRuntimeResult,
  CodexWebsocketRuntimeSendInput,
  CodexWebsocketSession,
  CodexWebsocketSessionStore,
} from './types.js';

function isTerminalEvent(payload: Record<string, unknown>): boolean {
  const type = asTrimmedString(payload.type);
  return type === 'response.completed'
    || type === 'response.failed'
    || type === 'response.incomplete'
    || type === 'error';
}

function isRuntimeErrorEvent(payload: Record<string, unknown>): boolean {
  const type = asTrimmedString(payload.type);
  return type === 'error';
}

function extractFailureTerminalStatus(payload: Record<string, unknown>): number {
  const response = isRecord(payload.response) ? payload.response : null;
  const responseError = response && isRecord(response.error) ? response.error : null;
  const topLevelError = isRecord(payload.error) ? payload.error : null;
  const candidates = [
    payload.status,
    payload.statusCode,
    payload.code,
    topLevelError?.status,
    topLevelError?.statusCode,
    topLevelError?.code,
    responseError?.status,
    responseError?.statusCode,
    responseError?.code,
  ];
  for (const candidate of candidates) {
    const status = asFiniteNumber(candidate);
    if (status !== undefined) return status;
  }
  return 502;
}

function extractTerminalErrorMessage(payload: Record<string, unknown>): string {
  const type = asTrimmedString(payload.type);
  if (type === 'error' && isRecord(payload.error)) {
    return asTrimmedString(payload.error.message) || 'upstream websocket error';
  }
  if ((type === 'response.failed' || type === 'response.incomplete') && isRecord(payload.response)) {
    if (isRecord(payload.response.error)) {
      return asTrimmedString(payload.response.error.message) || `upstream ${type}`;
    }
    if (isRecord(payload.response.incomplete_details)) {
      return asTrimmedString(payload.response.incomplete_details.reason) || `upstream ${type}`;
    }
  }
  return `upstream ${type || 'websocket error'}`;
}

export class CodexWebsocketRuntimeError extends Error {
  events: Array<Record<string, unknown>>;
  status?: number;
  payload?: unknown;
  readonly outputStarted: boolean;
  readonly originalFrame?: string;

  constructor(
    message: string,
    options?: {
      events?: Array<Record<string, unknown>>;
      status?: number;
      payload?: unknown;
      outputStarted?: boolean;
      originalFrame?: string;
    },
  ) {
    super(message);
    this.name = 'CodexWebsocketRuntimeError';
    this.events = options?.events ?? [];
    this.status = options?.status;
    this.payload = options?.payload;
    this.outputStarted = options?.outputStarted ?? false;
    this.originalFrame = options?.originalFrame;
  }
}

async function readUnexpectedResponseBody(response: IncomingMessage): Promise<string> {
  return await new Promise<string>((resolve) => {
    const chunks: Buffer[] = [];
    response.on('data', (chunk) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });
    response.once('end', () => {
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    response.once('error', () => {
      resolve('');
    });
  });
}

async function waitForSocketOpen(socket: WebSocket, signal?: AbortSignal): Promise<void> {
  signal?.throwIfAborted();
  if (socket.readyState === WebSocket.OPEN) return;
  if (socket.readyState !== WebSocket.CONNECTING) {
    throw new Error('upstream websocket is not open');
  }
  await new Promise<void>((resolve, reject) => {
    const cleanup = () => {
      socket.off('open', onOpen);
      socket.off('error', onError);
      socket.off('close', onClose);
      socket.off('unexpected-response', onUnexpectedResponse);
      signal?.removeEventListener('abort', onAbort);
    };
    const onOpen = () => {
      cleanup();
      resolve();
    };
    const onAbort = () => {
      cleanup();
      socket.once('error', () => undefined);
      socket.terminate();
      reject(signal?.reason);
    };
    const onError = (error: Error) => {
      cleanup();
      reject(error);
    };
    const onClose = () => {
      cleanup();
      reject(new Error('upstream websocket closed before opening'));
    };
    const onUnexpectedResponse = (_request: unknown, response: IncomingMessage) => {
      void readUnexpectedResponseBody(response).then((body) => {
        cleanup();
        reject(new CodexWebsocketRuntimeError(
          body.trim() || response.statusMessage || `upstream websocket upgrade failed with status ${response.statusCode || 502}`,
          {
            status: response.statusCode || 502,
            payload: parseJsonSafe(body),
          },
        ));
      });
    };
    socket.once('open', onOpen);
    socket.once('error', onError);
    socket.once('close', onClose);
    socket.once('unexpected-response', onUnexpectedResponse);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function closeSocket(socket: WebSocket | null): Promise<void> {
  if (!socket) return;
  if (socket.readyState === WebSocket.CLOSED) return;
  await new Promise<void>((resolve) => {
    const onClose = () => resolve();
    socket.once('close', onClose);
    try {
      socket.close();
    } catch {
      socket.off('close', onClose);
      resolve();
    }
    setTimeout(() => {
      socket.off('close', onClose);
      resolve();
    }, 200);
  });
}

function clearSessionSocket(session: CodexWebsocketSession, socket: WebSocket): void {
  if (session.socket !== socket) return;
  session.socket = null;
  session.socketUrl = null;
}

async function ensureSessionSocket(
  session: CodexWebsocketSession,
  input: CodexWebsocketRuntimeSendInput,
): Promise<{ socket: WebSocket; reusedSession: boolean }> {
  const requestUrl = toCodexWebsocketUrl(input.requestUrl);
  const existing = session.socket;
  if (
    existing
    && session.socketUrl === requestUrl
    && session.credentialRevision === input.credentialRevision
    && existing.readyState === WebSocket.OPEN
  ) {
    return {
      socket: existing,
      reusedSession: true,
    };
  }

  if (existing) {
    await closeSocket(existing);
    clearSessionSocket(session, existing);
  }

  input.signal?.throwIfAborted();
  const { handshake } = input;
  const nextSocket = new WebSocket(requestUrl, handshake ? {
    headers: input.headers,
    perMessageDeflate: handshake.perMessageDeflate,
    finishRequest: (request) => finishWebsocketHandshake(request, handshake.order),
  } : {
    headers: buildCodexWebsocketHandshakeHeaders(input.headers),
  });
  try {
    await waitForSocketOpen(nextSocket, input.signal);
  } catch (error) {
    if (nextSocket.readyState === WebSocket.CONNECTING) {
      nextSocket.once('error', () => undefined);
      nextSocket.terminate();
    }
    throw error;
  }
  session.socket = nextSocket;
  session.socketUrl = requestUrl;
  session.credentialRevision = input.credentialRevision;

  nextSocket.on('close', () => {
    clearSessionSocket(session, nextSocket);
  });
  nextSocket.on('error', () => {
    clearSessionSocket(session, nextSocket);
  });

  return {
    socket: nextSocket,
    reusedSession: false,
  };
}

async function sendSessionRequestAttempt(
  session: CodexWebsocketSession,
  input: CodexWebsocketRuntimeSendInput & {
    recovered: boolean;
    body: Record<string, unknown>;
  },
): Promise<CodexWebsocketRuntimeResult> {
  input.signal?.throwIfAborted();
  const { socket, reusedSession } = await ensureSessionSocket(session, input);
  if (input.signal?.aborted) {
    clearSessionSocket(session, socket);
    socket.terminate();
    input.signal.throwIfAborted();
  }
  const events: Array<Record<string, unknown>> = [];
  let outputStarted = false;
  const messages = on(socket, 'message', {
    close: ['close'],
    highWaterMark: 1,
    lowWaterMark: 1,
    signal: input.signal,
  });
  const forward = input.onEvent;
  const onAbort = () => socket.terminate();
  input.signal?.addEventListener('abort', onAbort, { once: true });
  try {
    await new Promise<void>((resolve, reject) => {
      const payload = input.originalFrame ?? JSON.stringify(buildCodexWebsocketRequestBody(input.body));
      input.onDispatch?.(input.recovered, input.body, input.originalFrame !== undefined);
      socket.send(payload, (error) => {
        if (error) reject(error);
        else resolve();
      });
    });

    for await (const [payload] of messages) {
      input.signal?.throwIfAborted();
      const text = String(payload);
      const parsed = parseJsonSafe(text);
      if (!isRecord(parsed)) continue;
      const terminal = isTerminalEvent(parsed);
      if (terminal && (isRuntimeErrorEvent(parsed) || isResponsesPreviousResponseNotFoundError({
        payload: parsed, rawErrText: extractTerminalErrorMessage(parsed),
      }))) {
        events.push(parsed);
        throw new CodexWebsocketRuntimeError(extractTerminalErrorMessage(parsed), {
          events, outputStarted, status: extractFailureTerminalStatus(parsed), payload: parsed, originalFrame: text,
        });
      }
      if (forward) {
        outputStarted = true;
        await awaitRequestOperation(() => forward(parsed, text), input.signal);
      } else {
        events.push(parsed);
      }
      if (!terminal) continue;
      rememberCodexSessionResponseId(session.sessionId, parsed);
      return { events, reusedSession };
    }
    throw new CodexWebsocketRuntimeError('stream closed before response.completed', { events, outputStarted });
  } catch (error) {
    clearSessionSocket(session, socket);
    socket.terminate();
    input.signal?.throwIfAborted();
    if (error instanceof CodexWebsocketRuntimeError) throw error;
    throw new CodexWebsocketRuntimeError(errorMessage(error), { events, outputStarted });
  } finally {
    input.signal?.removeEventListener('abort', onAbort);
    await messages.return?.();
    if (socket.isPaused && socket.readyState === WebSocket.OPEN) socket.resume();
  }
}

async function sendSessionRequest(
  session: CodexWebsocketSession,
  input: CodexWebsocketRuntimeSendInput,
): Promise<CodexWebsocketRuntimeResult> {
  const { continuation } = input;
  let currentBody = prepareResponsesContinuation(input.body, session.sessionId, continuation?.turn);
  let previousResponseRecoveryTried = false;

  for (;;) {
    try {
      return await sendSessionRequestAttempt(session, {
        ...input,
        recovered: previousResponseRecoveryTried,
        body: currentBody,
        originalFrame: !previousResponseRecoveryTried && currentBody === input.body ? input.originalFrame : undefined,
      });
    } catch (error) {
      if (
        !(error instanceof CodexWebsocketRuntimeError)
        || !isResponsesPreviousResponseNotFoundError({
          payload: error.payload ?? error.events[error.events.length - 1],
          rawErrText: error.message,
        })
      ) {
        throw error;
      }

      clearCodexSessionResponseId(session.sessionId, asTrimmedString(currentBody.previous_response_id));
      if (previousResponseRecoveryTried || error.outputStarted || captureProxyUsage(error.payload).upstreamUsagePresent) throw error;
      const fullInput = responsesRecoveryInput(currentBody, continuation?.turn, input.body);
      const retry = fullInput && continuation ? continuation.rebuild(fullInput) : currentBody;
      currentBody = stripResponsesPreviousResponseId(retry).body;
      previousResponseRecoveryTried = true;
    }
  }
}

export function createCodexWebsocketRuntime(input?: {
  sessionStore?: CodexWebsocketSessionStore;
}) {
  const sessionStore = input?.sessionStore || createCodexWebsocketSessionStore();

  return {
    async sendRequest(payload: CodexWebsocketRuntimeSendInput): Promise<CodexWebsocketRuntimeResult> {
      const signal = combineRequestSignal(payload.signal);
      const sessionId = payload.sessionId.trim();
      if (!sessionId) {
        throw new CodexWebsocketRuntimeError('missing websocket session id');
      }

      const session = sessionStore.getOrCreate(sessionId);
      const run = session.queue.then(() => {
        signal?.throwIfAborted();
        return sendSessionRequest(session, { ...payload, signal });
      });
      session.queue = run.then(() => undefined, () => undefined);
      return awaitRequestOperation(() => run, signal);
    },

    async closeSession(sessionId: string): Promise<void> {
      const session = sessionStore.take(sessionId);
      if (!session) return;
      await session.queue;
      await closeSocket(session.socket);
      session.socket = null;
      session.socketUrl = null;
      // Intentionally preserve the remembered previous_response_id across
      // websocket reconnects. Closing a transport session should not sever the
      // logical downstream continuation chain for the same session key.
    },

    async closeAllSessions(): Promise<void> {
      const sessions = sessionStore.list();
      for (const session of sessions) {
        await this.closeSession(session.sessionId);
      }
    },
  };
}
