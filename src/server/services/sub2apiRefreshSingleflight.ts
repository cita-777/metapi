import type { schema } from '../db/index.js';
import { refreshSub2ApiManagedSession } from './sub2apiManagedAuth.js';

type RefreshParams = {
  account: typeof schema.accounts.$inferSelect;
  site: typeof schema.sites.$inferSelect;
  currentAccessToken: string;
  currentExtraConfig: string | null;
};

const refreshInFlight = new Map<string, Promise<Awaited<ReturnType<typeof refreshSub2ApiManagedSession>>>>();

export async function refreshSub2ApiManagedSessionSingleflight(params: RefreshParams) {
  const { account, site } = params;
  const key = JSON.stringify([account.id, account.identityRevision, site.id, site.platform, site.url]);
  const existing = refreshInFlight.get(key);
  if (existing) {
    return existing;
  }

  const promise = refreshSub2ApiManagedSession(params).finally(() => {
    refreshInFlight.delete(key);
  });
  refreshInFlight.set(key, promise);
  return promise;
}

export function __resetSub2ApiManagedRefreshSingleflightForTests() {
  refreshInFlight.clear();
}
