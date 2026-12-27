import type WebSocket from 'ws';

export type CodexWebsocketRuntimeSendInput = {
  onDispatch?: (recovered: boolean, body: Record<string, unknown>) => void;
  /** 有本地历史时由调用方处理续接，仅在上游拒绝 ID 后重建完整请求。 */
  buildRequestWithHistory?: () => Record<string, unknown>;
  signal?: AbortSignal;
  credentialRevision?: string;
  /** 已转发的中间帧不在结果中重复返回。等待写完一帧后再读取下一帧。 */
  onIntermediateEvent?: (event: Record<string, unknown>) => Promise<void>;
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
