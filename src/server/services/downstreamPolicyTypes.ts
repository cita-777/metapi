import type { ConversationProtocol } from '../../shared/proxyLogMeta.js';
import type { ProtocolRoutingMode } from '../../shared/tokenRouteContract.js';

export type { ProtocolRoutingMode } from '../../shared/tokenRouteContract.js';

export interface ProtocolRequestConstraints {
  hasRemoteDocumentUrl?: boolean;
  hasAssistantToolCallHistory?: boolean;
  wantsContinuationAwareResponses?: boolean;
}

export interface ProtocolRouting extends ProtocolRequestConstraints {
  mode: ProtocolRoutingMode;
  protocol: ConversationProtocol;
}

export type DownstreamAccountTokenCredentialRef = {
  kind: 'account_token';
  siteId: number;
  accountId: number;
  tokenId: number;
};

export type DownstreamDefaultApiKeyCredentialRef = {
  kind: 'default_api_key';
  siteId: number;
  accountId: number;
};

export type DownstreamExcludedCredentialRef =
  | DownstreamAccountTokenCredentialRef
  | DownstreamDefaultApiKeyCredentialRef;

export interface DownstreamRoutingPolicy {
  /** 只在本次对话请求内传递，不写入下游密钥。 */
  protocolRouting?: ProtocolRouting;
  supportedModels: string[];
  allowedRouteIds: number[];
  siteWeightMultipliers: Record<number, number>;
  excludedSiteIds: number[];
  excludedCredentialRefs: DownstreamExcludedCredentialRef[];
  denyAllWhenEmpty?: boolean;
}

export const EMPTY_DOWNSTREAM_ROUTING_POLICY: DownstreamRoutingPolicy = {
  supportedModels: [],
  allowedRouteIds: [],
  siteWeightMultipliers: {},
  excludedSiteIds: [],
  excludedCredentialRefs: [],
};
