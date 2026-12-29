import { useLayoutEffect, useState, useSyncExternalStore } from 'react';
import { useIsPresent } from 'motion/react';
import { getAuthSession, subscribeAuthSession } from '../../../../authSession';
import { ApiError, api, type ApiRequestOptions } from '../../../../api';
import { isRecord } from '../../../../valueHelpers';
import type { KeyBatchResult } from '../../../../../shared/keyAdminContracts';
import { toast } from '@/components/ui/toast';

export function useCredentialSession(clear: () => void) {
  const session = useSyncExternalStore(subscribeAuthSession, getAuthSession, getAuthSession);
  const [generation] = useState(session.generation);
  const present = useIsPresent();
  const current = present && generation === session.generation;
  useLayoutEffect(() => {
    if (generation !== session.generation) clear();
  }, [generation, session.generation, clear]);
  return current;
}

export function isUnconfirmedKeyWrite(error: unknown): error is ApiError {
  return error instanceof ApiError && isRecord(error.payload) && error.payload.reason === 'unconfirmed';
}

export function keyFailures({ outcomes }: KeyBatchResult) {
  return outcomes.flatMap(({ id, ...outcome }) =>
    outcome.status === 'cancelled' ? [{ id, message: '已取消，尚未提交' }]
      : 'message' in outcome ? [{ id, message: outcome.message }] : []);
}

export async function singleKey(batch: Promise<KeyBatchResult>) {
  const result = await batch;
  const [failure] = keyFailures(result);
  if (failure) {
    if (result.outcomes[0]?.status === 'unconfirmed') throw new ApiError(502, failure.message, { reason: 'unconfirmed' });
    throw new Error(failure.message);
  }
  return { id: result.outcomes[0]!.id };
}

export function resetUsage(id: number, options: ApiRequestOptions) {
  return singleKey(api.downstreamKeys.batch({ ids: [id], action: 'resetUsage' }, options));
}

export async function withBatchStop<T>(count: number, size: number, run: (stop?: AbortSignal) => Promise<T>) {
  if (count <= size) return run();
  const controller = new AbortController();
  const id = toast.working('正在分批提交…', { stop: () => controller.abort() });
  try {
    return await run(controller.signal);
  } finally {
    toast.close(id);
  }
}
