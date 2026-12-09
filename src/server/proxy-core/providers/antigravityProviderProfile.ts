import { googleInternalPath } from './googleInternalPath.js';
import type { PreparedProviderRequest, PrepareProviderRequestInput, ProviderProfile } from './types.js';
import { resolveAntigravityProviderAction } from './antigravityRuntime.js';

const ANTIGRAVITY_RUNTIME_USER_AGENT = 'antigravity/1.19.6 darwin/arm64';

export const antigravityProviderProfile: ProviderProfile = {
  id: 'antigravity',
  prepareRequest(input: PrepareProviderRequestInput): PreparedProviderRequest {
    const action = resolveAntigravityProviderAction(input.action, input.stream, input.modelName);
    const projectId = input.oauthProjectId?.trim() ?? '';
    return {
      path: googleInternalPath(action),
      headers: {
        Authorization: input.baseHeaders.Authorization,
        'Content-Type': 'application/json',
        Accept: action === 'streamGenerateContent' ? 'text/event-stream' : 'application/json',
        'User-Agent': ANTIGRAVITY_RUNTIME_USER_AGENT,
      },
      body: {
        project: projectId,
        model: input.modelName,
        request: input.body,
      },
      runtime: {
        executor: 'antigravity',
        modelName: input.modelName,
        stream: input.stream,
        oauthProjectId: projectId,
        action,
      },
    };
  },
};
