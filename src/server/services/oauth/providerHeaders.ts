import type { schema } from '../../db/index.js';
import { type buildOauthInfo, getOauthInfoFromAccount } from './oauthAccount.js';
import { getOAuthProviderDefinition } from './providers.js';

type OauthExtraConfigInput = Parameters<typeof buildOauthInfo>[0];
type OauthProviderHeaderAccountInput = Pick<
  typeof schema.accounts.$inferSelect,
  'extraConfig' | 'oauthProvider' | 'oauthAccountKey' | 'oauthProjectId'
> & {
  extraConfig?: OauthExtraConfigInput;
};

export function buildOauthProviderHeaders(input: {
  account?: OauthProviderHeaderAccountInput | null;
  extraConfig?: OauthExtraConfigInput;
  downstreamHeaders?: Record<string, unknown>;
}) {
  const oauth = getOauthInfoFromAccount(input.account || {
    extraConfig: input.extraConfig,
  });
  if (!oauth) return {};
  const definition = getOAuthProviderDefinition(oauth.provider);
  if (!definition?.buildProxyHeaders) return {};
  return definition.buildProxyHeaders({
    oauth,
    downstreamHeaders: input.downstreamHeaders,
  });
}
