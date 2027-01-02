import type WebSocket from 'ws';
import type { WebsocketTurn } from '../responsesContinuation.js';

export type CodexWebsocketRuntimeSendInput = {
  onDispatch?: (recovered: boolean, body: Record<string, unknown>, sentOriginal: boolean) => void;
  handshake?: { order: string[]; perMessageDeflate: boolean };
  originalFrame?: string;
  continuation?: {
    turn: WebsocketTurn;
    rebuild: (input: unknown[]) => Record<string, unknown>;
  };
  signal?: AbortSignal;
  credentialRevision?: string;
  /** 等待写完一帧后再读取下一帧。已交付的事件不在结果中重复返回。 */
  onEvent?: (event: Record<string, unknown>, text: string) => Promise<void>;
  sessionId: string;
  requestUrl: string;
  headers: Record<string, string>;
  body: Record<string, unknown>;
};

export type CodexWebsocketRuntimeResult = {
  events: Array<Record<string, unknown>>;
  reusedSession: boolean;
};

export type CodexWebsocketSession = {
  sessionId: string;
  socket: WebSocket | null;
  socketUrl: string | null;
  credentialRevision?: string;
  queue: Promise<unknown>;
};

export type CodexWebsocketSessionStore = {
  getOrCreate(sessionId: string): CodexWebsocketSession;
  take(sessionId: string): CodexWebsocketSession | null;
  list(): CodexWebsocketSession[];
};
