export declare const protocolRoutingModes: readonly ['default', 'prefer', 'strict'];
export type ProtocolRoutingMode = typeof protocolRoutingModes[number];
export declare const conversationProtocols: readonly ['chat', 'messages', 'responses', 'gemini'];
export declare const ROUTE_DECISION_REFRESH_TASK_TYPE = "route-decision.refresh";
export type RouteMode = 'pattern' | 'explicit_group';
export type RouteDecisionCandidate = {
    channelId: number;
    accountId: number;
    username: string;
    siteName: string;
    tokenName: string;
    /** Actual upstream model used by this channel after mapping/display-name resolution. */
    sourceModel?: string;
    priority: number;
    weight: number;
    eligible: boolean;
    recentlyFailed: boolean;
    avoidedByRecentFailure: boolean;
    probability: number;
    reason: string;
    protocolDisposition?: 'excluded' | 'deferred';
};
export type RouteDecision = {
    requestedModel: string;
    actualModel: string;
    matched: boolean;
    selectedChannelId?: number;
    selectedLabel?: string;
    summary: string[];
    candidates: RouteDecisionCandidate[];
};
export declare function normalizeTokenRouteMode(routeMode: unknown): RouteMode;
