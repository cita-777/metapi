import { TRPCError } from '@trpc/server';
import * as tokens from '../services/accountTokenAdminService.js';
import * as keys from '../services/downstreamApiKeyAdminService.js';
import { downstreamKeyTrend, summarizeDownstreamKeys } from '../services/downstreamKeyStats.js';
import { startAccountTokenSync } from '../services/accountTokenSyncTask.js';
import { KeyAdminError, type SecretReadAccess } from '../services/keyAdminAccess.js';
import { DuplicateModelKeyCreation } from '../services/managedModelKeyService.js';
import { OpenRouterCreationError } from '../services/platforms/openrouter.js';
import { ResourceIdentityError } from '../services/accountIdentityService.js';
import { manageOpenRouterKeys, OpenRouterKeyRefreshError } from '../services/openRouterKeyManagement.js';
import { AdminDiagnostic, type AdminContext } from './trpc.js';

async function execute<T>(operation: () => Promise<T>) {
  try {
    return await operation();
  } catch (error) {
    if (error instanceof DuplicateModelKeyCreation) {
      throw new TRPCError({ code: 'CONFLICT', cause: new AdminDiagnostic(error.message, error.code) });
    }
    if (error instanceof OpenRouterCreationError) {
      const rejected = error.outcome === 'not_created';
      throw new TRPCError({
        code: rejected ? 'BAD_REQUEST' : 'BAD_GATEWAY',
        cause: new AdminDiagnostic(error.message, rejected ? 'openrouter_rejected' : 'unconfirmed'),
      });
    }
    if (error instanceof keys.KeyPolicyError) {
      throw new TRPCError({ code: 'BAD_REQUEST', cause: new AdminDiagnostic(error.message, 'invalid_policy') });
    }
    if (!(error instanceof KeyAdminError || error instanceof ResourceIdentityError)) throw new TRPCError({ code: 'INTERNAL_SERVER_ERROR' });
    const status = error.statusCode;
    const reason = error instanceof KeyAdminError ? error.code
      : error instanceof OpenRouterKeyRefreshError ? 'refresh_required' : 'openrouter_rejected';
    throw new TRPCError({
      code: status === 400 ? 'BAD_REQUEST' : status === 403 ? 'FORBIDDEN' : status === 404 ? 'NOT_FOUND'
        : status === 409 ? 'CONFLICT' : status === 422 ? 'UNPROCESSABLE_CONTENT' : status === 502 ? 'BAD_GATEWAY' : 'INTERNAL_SERVER_ERROR',
      cause: new AdminDiagnostic(error.message, reason),
    });
  }
}

export function createKeyServices(access: SecretReadAccess): Pick<AdminContext, 'accountTokens' | 'downstreamKeys'> {
  return {
    accountTokens: {
      list: input => execute(() => tokens.listAdminAccountTokens(input)),
      groups: input => execute(() => tokens.readAdminTokenGroups(input)),
      readSecret: input => execute(() => tokens.readAccountTokenSecret(input, access)),
      setDefault: input => execute(() => tokens.setAdminDefaultToken(input)),
      save: input => execute(() => tokens.saveAdminAccountToken(input)),
      edit: input => execute(() => tokens.editAdminAccountToken(input)),
      reassign: input => execute(() => tokens.reassignAdminAccountToken(input)),
      createUpstream: input => execute(() => tokens.createAdminUpstreamToken(input)),
      manageOpenRouterKeys: input => execute(() => manageOpenRouterKeys(input)),
      batch: (input, signal) => execute(() => tokens.maintainAccountTokens(input, signal)),
      refreshCoverage: input => execute(() => tokens.refreshAdminTokenCoverage(input)),
      sync: input => execute(async () => {
        const { coverage, ...result } = await tokens.syncAdminAccountTokens(input);
        return { result, coverage };
      }),
      syncAll: startAccountTokenSync,
    },
    downstreamKeys: {
      list: () => execute(keys.listAdminDownstreamKeys),
      readSecret: input => execute(() => keys.readDownstreamKeySecret(input, access)),
      create: input => execute(() => keys.saveDownstreamKey(input, false)),
      edit: input => execute(() => keys.saveDownstreamKey(input, true)),
      batch: (input, signal) => execute(() => keys.maintainDownstreamKeys(input, signal)),
      summary: input => execute(() => summarizeDownstreamKeys(input)),
      trend: input => execute(() => downstreamKeyTrend(input)),
    },
  };
}
