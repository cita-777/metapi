import { createRateLimitCheck } from './requestRateLimit.js';

const budgets = {
  listOAuthProviders: 60, startOAuthSession: 20, getOAuthSession: 120, submitOAuthCallback: 30,
  listOAuthConnections: 60, startOAuthRebind: 20, deleteOAuthConnection: 20,
  prepareIdentity: 20, confirmIdentity: 30, updateProxy: 20, refreshQuota: 20, import: 20,
  createUnit: 20, updateUnit: 20, deleteUnit: 20, watch: 120,
};

export function limitOauth(operation: keyof typeof budgets, clientIp: string) {
  const shared = ['startOAuthRebind', 'deleteOAuthConnection', 'refreshQuota', 'updateProxy', 'import', 'createUnit', 'updateUnit', 'deleteUnit'].includes(operation);
  const max = budgets[operation];
  const consume = (bucket: string, points: number) => {
    const limit = createRateLimitCheck({ bucket: 'oauth-' + bucket, max: points, windowMs: 60_000 })(clientIp);
    if (!limit.allowed) return limit.retryAfterSec;
    limit.record();
  };
  return (shared && consume('connection-mutate', 20)) || consume(operation === 'confirmIdentity' ? 'submitOAuthCallback' : operation === 'prepareIdentity' ? 'startOAuthSession' : operation, max);
}
