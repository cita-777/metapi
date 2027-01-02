// 由 npm run admin:contract:generate 生成。
export interface AdminHttpOperations {
  "listSites": {
    method: "GET";
    path: "/api/sites";
    input: {
      query: {};
    };
    responses: {
      200: {
          id: number;
          name: string;
          url: string;
          platform: string;
          status: "active" | "disabled";
          useSystemProxy: boolean;
          externalCheckinUrl: string | null;
          checkinPreset: string;
          customHeadersOverrideRequestHeaders: boolean;
          preserveOriginalContent: boolean;
          isPinned: boolean;
          sortOrder: number;
          globalWeight: number;
          maxConcurrency: number;
          postRefreshProbeEnabled: boolean;
          postRefreshProbeModel: string;
          postRefreshProbeScope: "single" | "all";
          postRefreshProbeLatencyThresholdMs: number;
          apiEndpoints: {
              url: string;
              enabled: boolean;
              sortOrder: number;
              id: number;
          }[];
          hasProxy: boolean;
          hasCustomHeaders: boolean;
          checkinDetection: ({
              detectedAt: string;
              accountId: number | null;
              state: "matched";
              presetId: string;
          } | {
              detectedAt: string;
              accountId: number | null;
              state: "ambiguous";
              candidates: string[];
          } | {
              detectedAt: string;
              accountId: number | null;
              state: "unknown" | "needs_login" | "blocked" | "temporary_failure";
          }) | null;
          connectionModes: ("apikey" | "session" | "password")[];
          oauthProvider: string | null;
          oauthAccountCount: number;
          accountCount: number;
          totalBalanceUsd: number | null;
          subscriptionSummary: {
              activeCount: number;
              totalUsedUsd: number;
              totalMonthlyLimitUsd: number | null;
              totalRemainingUsd: number | null;
              nextExpiresAt: string | null;
              planNames: string[];
              updatedAt: number | null;
          } | null;
      }[];
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "getSite": {
    method: "GET";
    path: "/api/sites/{id}";
    input: {
      params: {
          id: number;
      };
    };
    responses: {
      200: {
          id: number;
          name: string;
          url: string;
          platform: string;
          status: "active" | "disabled";
          useSystemProxy: boolean;
          externalCheckinUrl: string | null;
          checkinPreset: string;
          customHeadersOverrideRequestHeaders: boolean;
          preserveOriginalContent: boolean;
          isPinned: boolean;
          sortOrder: number;
          globalWeight: number;
          maxConcurrency: number;
          postRefreshProbeEnabled: boolean;
          postRefreshProbeModel: string;
          postRefreshProbeScope: "single" | "all";
          postRefreshProbeLatencyThresholdMs: number;
          apiEndpoints: {
              url: string;
              enabled: boolean;
              sortOrder: number;
              id: number;
          }[];
          hasProxy: boolean;
          hasCustomHeaders: boolean;
          checkinDetection: ({
              detectedAt: string;
              accountId: number | null;
              state: "matched";
              presetId: string;
          } | {
              detectedAt: string;
              accountId: number | null;
              state: "ambiguous";
              candidates: string[];
          } | {
              detectedAt: string;
              accountId: number | null;
              state: "unknown" | "needs_login" | "blocked" | "temporary_failure";
          }) | null;
          connectionModes: ("apikey" | "session" | "password")[];
          oauthProvider: string | null;
          oauthAccountCount: number;
          accountCount: number;
          totalBalanceUsd: number | null;
          subscriptionSummary: {
              activeCount: number;
              totalUsedUsd: number;
              totalMonthlyLimitUsd: number | null;
              totalRemainingUsd: number | null;
              nextExpiresAt: string | null;
              planNames: string[];
              updatedAt: number | null;
          } | null;
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "listCheckinPresets": {
    method: "GET";
    path: "/api/checkin-presets";
    input: {
      query: {};
    };
    responses: {
      200: {
          id: string;
          label: string;
          platform: string;
          automationMode: "automatic" | "conditional" | "recognize_only";
          rewardKind: "balance" | "points" | "welfare" | "expiring";
      }[];
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "detectSiteCheckin": {
    method: "POST";
    path: "/api/sites/{id}/checkin-detections";
    input: {
      params: {
          id: number;
      };
    };
    responses: {
      200: {
          detectedAt: string;
          accountId: number | null;
          state: "matched";
          presetId: string;
      } | {
          detectedAt: string;
          accountId: number | null;
          state: "ambiguous";
          candidates: string[];
      } | {
          detectedAt: string;
          accountId: number | null;
          state: "unknown" | "needs_login" | "blocked" | "temporary_failure";
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      422: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "detectSite": {
    method: "POST";
    path: "/api/site-detections";
    input: {
      body: {
          url: string;
      };
    };
    responses: {
      200: {
          url: string;
          platform: string;
          initializationPresetId?: string | undefined;
          supportsCheckinPresets?: boolean | undefined;
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "createSite": {
    method: "POST";
    path: "/api/sites";
    input: {
      body: {
          useSystemProxy?: boolean | undefined;
          externalCheckinUrl?: (string | null) | undefined;
          checkinPreset?: string | undefined;
          customHeadersOverrideRequestHeaders?: boolean | undefined;
          preserveOriginalContent?: boolean | undefined;
          isPinned?: boolean | undefined;
          sortOrder?: number | undefined;
          globalWeight?: number | undefined;
          maxConcurrency?: number | undefined;
          postRefreshProbeEnabled?: boolean | undefined;
          postRefreshProbeModel?: string | undefined;
          postRefreshProbeScope?: ("single" | "all") | undefined;
          postRefreshProbeLatencyThresholdMs?: number | undefined;
          name: string;
          url: string;
          platform?: string | undefined;
          customHeaders?: ({
              [key: string]: string;
          } | null) | undefined;
          proxyUrl?: ((string | null) | undefined) | undefined;
          apiEndpoints?: ({
              url: string;
              enabled?: boolean | undefined;
              sortOrder?: number | undefined;
          }[] | null) | undefined;
          initializationPresetId?: string | undefined;
      };
    };
    responses: {
      201: {
          id: number;
          initializationPresetId: string | null;
          checkinPreset: string;
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
          existingSiteId?: number | undefined;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "patchSite": {
    method: "PATCH";
    path: "/api/sites/{id}";
    input: {
      params: {
          id: number;
      };
      body: {
          useSystemProxy?: boolean | undefined;
          externalCheckinUrl?: (string | null) | undefined;
          checkinPreset?: string | undefined;
          customHeadersOverrideRequestHeaders?: boolean | undefined;
          preserveOriginalContent?: boolean | undefined;
          isPinned?: boolean | undefined;
          sortOrder?: number | undefined;
          globalWeight?: number | undefined;
          maxConcurrency?: number | undefined;
          postRefreshProbeEnabled?: boolean | undefined;
          postRefreshProbeModel?: string | undefined;
          postRefreshProbeScope?: ("single" | "all") | undefined;
          postRefreshProbeLatencyThresholdMs?: number | undefined;
          name?: string | undefined;
          url?: string | undefined;
          platform?: string | undefined;
          customHeaders?: ({
              [key: string]: string;
          } | null) | undefined;
          proxyUrl?: ((string | null) | undefined) | undefined;
          apiEndpoints?: ({
              url: string;
              enabled?: boolean | undefined;
              sortOrder?: number | undefined;
          }[] | null) | undefined;
          scope: "ordinary";
          status?: ("active" | "disabled") | undefined;
      } | {
          scope: "oauth";
          status: "active";
      } | {
          scope: "oauth";
          preserveOriginalContent: boolean;
      };
    };
    responses: {
      200: {
          id: number;
          status: "active" | "disabled";
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
          existingSiteId?: number | undefined;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "probeSite": {
    method: "POST";
    path: "/api/sites/{id}/probes";
    input: {
      params: {
          id: number;
      };
      body: {
          siteScope: "ordinary" | "all";
          accountId?: number | undefined;
          latencyThresholdMs?: number | undefined;
          scope: "single";
          modelName?: string | undefined;
      } | {
          siteScope: "ordinary" | "all";
          accountId?: number | undefined;
          latencyThresholdMs?: number | undefined;
          scope: "all";
      };
    };
    responses: {
      200: {
          scope: "single" | "all";
          probed: number;
          unsupported: number;
          details: {
              modelName: string;
              status: "supported" | "unsupported" | "inconclusive" | "skipped";
              latencyMs: number | null;
              reason?: string | undefined;
          }[];
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      422: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "streamSiteProbe": {
    method: "POST";
    path: "/api/sites/{id}/probes/stream";
    input: {
      params: {
          id: number;
      };
      body: {
          siteScope: "ordinary" | "all";
          accountId?: number | undefined;
          latencyThresholdMs?: number | undefined;
          scope: "single";
          modelName?: string | undefined;
      } | {
          siteScope: "ordinary" | "all";
          accountId?: number | undefined;
          latencyThresholdMs?: number | undefined;
          scope: "all";
      };
    };
    responses: {
      200: AsyncIterable<{
          type: "start";
          scope: "single" | "all";
          modelsCount: number;
          modelsToProbe: string[];
      } | {
          modelName: string;
          status: "supported" | "unsupported" | "inconclusive" | "skipped";
          latencyMs: number | null;
          reason?: string | undefined;
          type: "model";
          latencyExceeded?: true | undefined;
      } | {
          type: "action";
          modelName: string;
          action: "disabled";
      } | {
          type: "complete";
          result: {
              scope: "single" | "all";
              probed: number;
              unsupported: number;
              details: {
                  modelName: string;
                  status: "supported" | "unsupported" | "inconclusive" | "skipped";
                  latencyMs: number | null;
                  reason?: string | undefined;
              }[];
          };
      } | {
          type: "error";
          code: string;
          message: string;
      }>;
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      422: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "listAccounts": {
    method: "GET";
    path: "/api/accounts";
    input: {
      query: {
          includeOauth?: boolean | undefined;
          refresh?: boolean | undefined;
      };
    };
    responses: {
      200: {
          generatedAt: string;
          accounts: {
              id: number;
              siteId: number;
              identityRevision: number;
              status: "active" | "disabled" | "expired";
              username: string | null;
              displayName: string;
              note: string;
              credentialMode: "auto" | "apikey" | "session";
              isPinned: boolean;
              sortOrder: number;
              unitCost: number | null;
              oauthProvider: string | null;
              checkinEnabled: boolean;
              balanceUsd: number | null;
              balanceUsedUsd: number | null;
              todaySpendUsd: number | null;
              hasModelKey?: boolean | undefined;
              modelCount: number;
              lastBalanceRefresh: string | null;
              capabilities: {
                  canCheckin: boolean;
                  canRefreshBalance: boolean;
                  proxyOnly: boolean;
              };
              runtimeHealth: {
                  state: "healthy" | "unhealthy" | "degraded" | "unknown" | "disabled";
                  reason: string;
                  checkedAt: string | null;
              };
              site: {
                  id: number;
                  name: string;
                  url: string;
                  platform: string;
                  status: "active" | "disabled";
              };
              hasProxy: boolean;
              platformUserId: number | null;
          }[];
          sites: {
              id: number;
              name: string;
              url: string;
              platform: string;
              status: "active" | "disabled";
              oauthAccountCount: number;
          }[];
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "verifyAccount": {
    method: "POST";
    path: "/api/account-verifications";
    input: {
      body: {
          accessToken: string;
          platformUserId?: number | undefined;
          siteId: number;
          credentialMode: "auto" | "apikey" | "session";
          proxyUrl?: (string | null) | undefined;
          accountId?: number | undefined;
      };
    };
    responses: {
      200: {
          verified: true;
          credentialMode: "session" | "apikey";
          platformUserId?: number | undefined;
          username?: string | undefined;
          balanceUsd?: (number | null) | undefined;
          modelCount?: number | undefined;
          models?: string[] | undefined;
      } | {
          verified: false;
          reason: "needs-user-id" | "invalid-user-id" | "invalid-access-token" | "shield-blocked" | "mode-mismatch" | "unverified" | "rate-limited";
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      422: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "createAccount": {
    method: "POST";
    path: "/api/accounts";
    input: {
      body: {
          accessToken: string;
          platformUserId?: number | undefined;
          siteId: number;
          credentialMode: "auto" | "apikey" | "session";
          proxyUrl?: (string | null) | undefined;
          refreshToken?: string | undefined;
          tokenExpiresAt?: number | undefined;
          apiToken?: string | undefined;
          username?: string | undefined;
          displayName?: string | undefined;
          note?: string | undefined;
          status?: ("active" | "disabled") | undefined;
          checkinEnabled?: boolean | undefined;
          skipModelFetch?: boolean | undefined;
          isPinned?: boolean | undefined;
          sortOrder?: number | undefined;
          unitCost?: (number | null) | undefined;
          autoCreateModelKey?: boolean | undefined;
          creationId?: string | undefined;
          limitUsd?: number | undefined;
      };
    };
    responses: {
      201: {
          accountId: number;
          identityRevision: number;
          status: "active" | "disabled" | "expired";
          initialization: {
              status: "queued";
              taskId: string;
              reused: boolean;
          } | {
              status: "skipped";
          } | {
              status: "completed";
          } | {
              status: "failed";
              failedSteps: ("schedule" | "tokens" | "balance" | "models" | "routes" | "quota")[];
          };
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      422: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "replaceAccountSession": {
    method: "PUT";
    path: "/api/accounts/{id}/session";
    input: {
      params: {
          id: number;
      };
      body: {
          accessToken: string;
          platformUserId?: number | undefined;
          refreshToken?: string | undefined;
          tokenExpiresAt?: number | undefined;
          expectedIdentityRevision: number;
          status: "active" | "disabled";
      };
    };
    responses: {
      200: {
          accountId: number;
          identityRevision: number;
          status: "active" | "disabled" | "expired";
          initialization: {
              status: "queued";
              taskId: string;
              reused: boolean;
          } | {
              status: "skipped";
          } | {
              status: "completed";
          } | {
              status: "failed";
              failedSteps: ("schedule" | "tokens" | "balance" | "models" | "routes" | "quota")[];
          };
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      422: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "listOAuthProviders": {
    method: "GET";
    path: "/api/oauth/providers";
    input: {
      query: {};
    };
    responses: {
      200: {
          defaults: {
              systemProxyConfigured: boolean;
          };
          providers: {
              provider: string;
              label: string;
              platform: string;
              enabled: boolean;
              loginType: "oauth";
              requiresProjectId: boolean;
              supportsDirectAccountRouting: boolean;
              supportsCloudValidation: boolean;
              supportsNativeProxy: boolean;
          }[];
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      422: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "startOAuthSession": {
    method: "POST";
    path: "/api/oauth/providers/{provider}/sessions";
    input: {
      params: {
          provider: string;
      };
      body: {
          proxyUrl?: (string | null) | undefined;
          useSystemProxy?: boolean | undefined;
          projectId?: string | undefined;
          initialStatus?: ("active" | "disabled") | undefined;
      };
    };
    responses: {
      201: {
          sessionId: string;
          provider: string;
          authorizationUrl: string;
          instructions: {
              redirectUri: string;
              callbackPort: number;
              callbackPath: string;
              manualCallbackDelayMs: number;
              sshTunnelCommand?: string | undefined;
              sshTunnelKeyCommand?: string | undefined;
          };
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      422: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "getOAuthSession": {
    method: "GET";
    path: "/api/oauth/sessions/{sessionId}";
    input: {
      params: {
          sessionId: string;
      };
    };
    responses: {
      200: {
          sessionId: string;
          provider: string;
          revision: number;
          createdAt: string;
          updatedAt: string;
          expiresAt: string;
          status: "pending";
      } | {
          sessionId: string;
          provider: string;
          revision: number;
          createdAt: string;
          updatedAt: string;
          expiresAt: string;
          status: "prepared";
      } | {
          sessionId: string;
          provider: string;
          revision: number;
          createdAt: string;
          updatedAt: string;
          expiresAt: string;
          status: "success";
          accountId: number;
          siteId: number;
          identityRevision: number;
      } | {
          sessionId: string;
          provider: string;
          revision: number;
          createdAt: string;
          updatedAt: string;
          expiresAt: string;
          status: "error";
          code: "identity_conflict" | "authorization_failed";
          recovery?: {
              accountId: number;
              identityRevision: number;
              created: boolean;
              sessionInvalid: boolean;
          } | undefined;
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      422: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "submitOAuthCallback": {
    method: "POST";
    path: "/api/oauth/sessions/{sessionId}/callbacks";
    input: {
      params: {
          sessionId: string;
      };
      body: {
          callbackUrl: string;
      };
    };
    responses: {
      200: {
          sessionId: string;
          provider: string;
          revision: number;
          createdAt: string;
          updatedAt: string;
          expiresAt: string;
          status: "pending";
      } | {
          sessionId: string;
          provider: string;
          revision: number;
          createdAt: string;
          updatedAt: string;
          expiresAt: string;
          status: "prepared";
      } | {
          sessionId: string;
          provider: string;
          revision: number;
          createdAt: string;
          updatedAt: string;
          expiresAt: string;
          status: "success";
          accountId: number;
          siteId: number;
          identityRevision: number;
      } | {
          sessionId: string;
          provider: string;
          revision: number;
          createdAt: string;
          updatedAt: string;
          expiresAt: string;
          status: "error";
          code: "identity_conflict" | "authorization_failed";
          recovery?: {
              accountId: number;
              identityRevision: number;
              created: boolean;
              sessionInvalid: boolean;
          } | undefined;
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      422: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "listOAuthConnections": {
    method: "GET";
    path: "/api/oauth/connections";
    input: {
      query: {
          accountId?: number | undefined;
          siteId?: number | undefined;
          beforeId?: number | undefined;
          limit?: number | undefined;
          offset?: number | undefined;
      };
    };
    responses: {
      200: {
          items: {
              accountId: number;
              identityRevision: number;
              accountStatus: "active" | "disabled" | "expired";
              siteId: number;
              site: {
                  id: number;
                  name: string;
                  url: string;
                  platform: string;
                  status: "active" | "disabled";
              };
              provider: string;
              username: string | null;
              email?: string | undefined;
              accountKey?: string | undefined;
              planType?: string | undefined;
              projectId?: string | undefined;
              modelCount: number;
              modelsPreview: string[];
              quota: {
                  status: "supported" | "unsupported" | "error";
                  source: "official" | "reverse_engineered";
                  lastSyncAt?: string | undefined;
                  subscription?: {
                      planType?: string | undefined;
                      activeStart?: string | undefined;
                      activeUntil?: string | undefined;
                  } | undefined;
                  windows: {
                      fiveHour: {
                          supported: boolean;
                          used?: (number | null) | undefined;
                          remaining?: (number | null) | undefined;
                          limit?: (number | null) | undefined;
                          resetAt?: (string | null) | undefined;
                      };
                      sevenDay: {
                          supported: boolean;
                          used?: (number | null) | undefined;
                          remaining?: (number | null) | undefined;
                          limit?: (number | null) | undefined;
                          resetAt?: (string | null) | undefined;
                      };
                  };
                  lastLimitResetAt?: string | undefined;
              };
              status: "healthy" | "abnormal";
              routeChannelCount: number;
              lastModelSyncAt?: string | undefined;
              modelSyncFailed: boolean;
              hasProxy: boolean;
              useSystemProxy: boolean;
              routeUnit: {
                  kind: "route_unit";
                  id: number;
                  name: string;
                  strategy: "round_robin" | "stick_until_unavailable";
                  memberCount: number;
              } | null;
          }[];
          total: number;
          limit: number;
          offset: number;
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      422: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "startOAuthRebind": {
    method: "POST";
    path: "/api/oauth/connections/{accountId}/sessions";
    input: {
      params: {
          accountId: number;
      };
      body: {
          proxyUrl?: (string | null) | undefined;
          useSystemProxy?: boolean | undefined;
          expectedIdentityRevision: number;
      };
    };
    responses: {
      201: {
          sessionId: string;
          provider: string;
          authorizationUrl: string;
          instructions: {
              redirectUri: string;
              callbackPort: number;
              callbackPath: string;
              manualCallbackDelayMs: number;
              sshTunnelCommand?: string | undefined;
              sshTunnelKeyCommand?: string | undefined;
          };
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      422: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "deleteOAuthConnection": {
    method: "DELETE";
    path: "/api/oauth/connections/{accountId}";
    input: {
      params: {
          accountId: number;
      };
      body: {
          expectedIdentityRevision: number;
      };
    };
    responses: {
      204: undefined;
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      404: {
          code: string;
          message: string;
      };
      409: {
          code: string;
          message: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      422: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
  "listCheckinLogs": {
    method: "GET";
    path: "/api/checkin/logs";
    input: {
      query: {
          limit?: number;
          offset?: number;
          accountId?: number | undefined;
          siteId?: number | undefined;
          q?: string;
          status?: "all" | "success" | "skipped" | "failed";
          from?: string | undefined;
          to?: string | undefined;
          includeDetached?: boolean;
      };
    };
    responses: {
      200: {
          items: {
              id: number;
              accountId: number | null;
              accountName: string | null;
              siteId: number | null;
              siteName: string | null;
              identityRevision: number | null;
              status: "success" | "skipped" | "failed";
              message: string | null;
              reward: string | null;
              presetId: string | null;
              presetLabel: string | null;
              outcomeLabel: string;
              rewardKind: ("balance" | "points" | "welfare" | "expiring") | null;
              verificationState: ("verified" | "unverified" | "not_applicable") | null;
              balanceReward: number;
              createdAt: string | null;
              canRetry: boolean;
          }[];
          total: number;
          limit: number;
          offset: number;
          summary: {
              success: number;
              skipped: number;
              failed: number;
          };
          retryTargets: {
              logId: number;
              accountId: number;
              identityRevision: number;
          }[];
          retryLimitReached: boolean;
      };
      400: {
          code: string;
          message: string;
      };
      401: {
          error: string;
      };
      403: {
          error: string;
      };
      413: {
          code: string;
          message: string;
      };
      415: {
          code: string;
          message: string;
      };
      429: {
          error: string;
      };
      500: {
          code: string;
          message: string;
      };
    };
  };
}
