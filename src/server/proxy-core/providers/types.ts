export type ProviderProfileId =
  | 'codex'
  | 'claude'
  | 'antigravity';

export type ProviderEndpoint =
  | 'chat'
  | 'messages'
  | 'responses';

export type ProviderAction =
  | 'generateContent'
  | 'streamGenerateContent'
  | 'countTokens';

export type ProviderRuntimeDescriptor = {
  executor: 'default' | 'gemini-native' | ProviderProfileId;
  modelName?: string;
  stream?: boolean;
  oauthProjectId?: string | null;
  action?: ProviderAction;
  /** 仅用于账户响应拆装。Gemini 原生入口自行拆装，跨协议转换器读取内层候选。 */
  geminiEnvelope?: 'gemini-cli';
};

export type PreparedProviderRequest = {
  path: string;
  headers: Record<string, string>;
  body: Record<string, unknown>;
  runtime: ProviderRuntimeDescriptor;
};

export type PrepareProviderRequestInput = {
  endpoint: ProviderEndpoint;
  modelName: string;
  stream: boolean;
  tokenValue: string;
  oauthProvider?: string;
  oauthProjectId?: string;
  sitePlatform?: string;
  baseHeaders: Record<string, string>;
  providerHeaders?: Record<string, string>;
  claudeHeaders?: Record<string, string>;
  codexSessionCacheKey?: string | null;
  codexExplicitSessionId?: string | null;
  responsesWebsocketTransport?: boolean;
  body: Record<string, unknown>;
  action?: ProviderAction;
};

export type ProviderProfile = {
  id: ProviderProfileId;
  prepareRequest(input: PrepareProviderRequestInput): PreparedProviderRequest;
};
