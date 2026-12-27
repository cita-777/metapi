export type ProxyLogUsageSource = 'upstream' | 'self-log' | 'unknown' | null;

export type ParsedProxyLogMetadata = {
  protocol?: ProxyProtocolLog;
  clientKind: string | null;
  sessionId: string | null;
  downstreamPath: string | null;
  upstreamPath: string | null;
  usageSource: ProxyLogUsageSource;
  messageText: string;
};

export declare function parseProxyLogMetadata(rawMessage: string): ParsedProxyLogMetadata;
export declare function parseProxyLogFields(rawMessage: string): Omit<ParsedProxyLogMetadata, 'protocol'>;
export declare const proxyProtocolPrefix: RegExp;

export type ConversationProtocol = 'chat' | 'messages' | 'responses' | 'gemini';
export type ProxyProtocol = ConversationProtocol | 'completions' | 'embeddings' | 'images' | 'search' | 'rerank' | 'videos';
export type ProxyTransport = 'http' | 'sse' | 'websocket';
export type ProxyRetryReason = 'body' | 'headers' | 'media_type' | 'oauth_refresh' | 'previous_response'
  | 'compact' | 'transport' | 'endpoint' | 'address' | 'capacity';
export type StreamEndReason = 'completed' | 'upstream_error' | 'client_abort' | 'timeout';
export type RequestBodyMode = 'original' | 'model' | 'credentials' | 'protocol' | 'stream' | 'session'
  | 'policy' | 'files' | 'source' | 'modified' | 'retry';
export type ProxyDispatch = {
  requestBody?: RequestBodyMode;
  endpoint: string;
  transport: ProxyTransport;
  retryReason?: ProxyRetryReason;
};
export type ProxyProtocolObservation = {
  downstreamProtocol: ProxyProtocol;
  downstreamTransport: ProxyTransport;
  dispatches: ProxyDispatch[];
  streamEndReason: StreamEndReason | null;
};
export type ProxyProtocolLog = ProxyProtocolObservation & {
  upstreamProtocol: ProxyProtocol | null;
  upstreamEndpoint: string | null;
  upstreamTransport: ProxyTransport | null;
  converted: boolean | null;
  dispatchCount: number;
  retryReasons: ProxyRetryReason[];
};

export declare function classifyProxyEndpoint(path: string): { endpoint: string; protocol: ProxyProtocol } | null;
export declare function serializeProxyProtocol(observation: ProxyProtocolObservation): string;
