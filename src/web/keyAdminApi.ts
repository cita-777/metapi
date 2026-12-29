import type { TRPCClient } from '@trpc/client';
import type { z } from 'zod';
import type { AppRouter } from '../server/trpc/router.js';
import * as keys from '../shared/keyAdminContracts.js';
import { taskReceiptSchema } from '../shared/adminOverviewContract.js';
import type { ApiError as TransportError, ApiRequestOptions } from './apiTransport.js';
import { httpStatusErrorMessage, ZOD_RESPONSE_ERROR_MESSAGE } from './domain/errorMessage.js';
import { isRecord } from './valueHelpers.js';

type Client = TRPCClient<AppRouter>;
type Rpc = <T>(options: ApiRequestOptions & Pick<RequestInit, 'cache' | 'redirect'>, call: (client: Client) => Promise<T>) => Promise<T>;
type Input<T extends z.ZodType> = z.input<T>;
export type DownstreamApiKeyTrendResponse = z.output<typeof keys.keyTrendResult>;
export type DownstreamApiKeyTrendBucket = DownstreamApiKeyTrendResponse['buckets'][number];

export function tokenTarget(row: keys.ManagementToken): keys.AccountTokenTarget {
  return { id: row.id, expectedRevision: row.revision, accountId: row.accountId, expectedIdentityRevision: row.account.identityRevision };
}

const unconfirmed = '未能确认操作结果，请先核对，勿重复提交';

export function createKeyAdminApi(rpc: Rpc, ApiError: typeof TransportError) {
  async function checked<T>(
    schema: z.ZodType<T>, options: ApiRequestOptions,
    call: (client: Client) => Promise<unknown>, write = false,
  ) {
    let result: unknown;
    try {
      result = await rpc({ ...options, cache: 'no-store', redirect: 'error' }, call);
    } catch (error) {
      if (error instanceof Error && error.name === 'AbortError') throw error;
      // 仅采用已分类的领域错误。代理原文和异常响应不交给详情、日志或重试入口。
      if (error instanceof ApiError) {
        const nested = isRecord(error.payload) ? error.payload.error : undefined;
        const data = isRecord(nested) && isRecord(nested.data) ? nested.data : undefined;
        const reason = data?.reason;
        if (typeof reason === 'string' && data?.httpStatus === error.status) {
          throw new ApiError(error.status, error.message, { reason });
        }
        if (error.status < 500 && error.status !== 408) throw new ApiError(error.status, httpStatusErrorMessage(error.status));
      }
      if (write) throw new ApiError(502, unconfirmed, { reason: 'unconfirmed' });
      throw new Error('读取失败，请稍后再试');
    }
    const parsed = schema.safeParse(result);
    if (!parsed.success) {
      if (write) throw new ApiError(502, unconfirmed, { reason: 'unconfirmed' });
      throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
    }
    return parsed.data;
  }

  async function secret(id: number, options: ApiRequestOptions, read: (client: Client) => Promise<unknown>) {
    const result = await checked(keys.keySecretSchema, options, read);
    if (result.id !== id) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
    return result.value;
  }

  return {
    accountTokens: {
      list: (accountId?: number, options: ApiRequestOptions = {}) =>
        checked(keys.tokenListResult, options, client => client.accountTokens.list.query({ accountId })),
      groups: (owner: keys.TokenOwner, options: ApiRequestOptions = {}) =>
        checked(keys.tokenGroups, options, client => client.accountTokens.groups.query(owner)),
      readSecret: (target: keys.AccountTokenTarget, options: ApiRequestOptions = {}) =>
        secret(target.id, options, client => client.accountTokens.readSecret.mutate(target)),
      setDefault: (target: keys.AccountTokenTarget, options: ApiRequestOptions = {}) =>
        checked(keys.committedToken, options, client => client.accountTokens.setDefault.mutate(target), true),
      save: (input: Input<typeof keys.accountTokenSaveSchema>, options: ApiRequestOptions = {}) =>
        checked(keys.tokenSaveResult, { timeoutMs: 120_000, ...options }, client => client.accountTokens.save.mutate(input), true),
      createUpstream: (input: Input<typeof keys.upstreamTokenCreateSchema>, options: ApiRequestOptions = {}) =>
        checked(keys.upstreamCreateResult, { timeoutMs: 120_000, ...options }, client => client.accountTokens.createUpstream.mutate(input), true),
      edit: (input: Input<typeof keys.accountTokenEditSchema>, options: ApiRequestOptions = {}) =>
        checked(keys.tokenEditResult, options, client => client.accountTokens.edit.mutate(input), true),
      reassign: (input: Input<typeof keys.accountTokenReassignSchema>, options: ApiRequestOptions = {}) =>
        checked(keys.tokenReassignResult, options, client => client.accountTokens.reassign.mutate(input), true),
      batch: (input: Input<typeof keys.accountTokenBatchSchema>, options: ApiRequestOptions = {}) =>
        checked(keys.keyBatchResultForIds(input.targets.map(target => target.id)), options,
          client => client.accountTokens.batch.mutate(input), true),
      refreshCoverage: (owner: keys.TokenOwner, options: ApiRequestOptions = {}) =>
        checked(keys.tokenCoverage, { timeoutMs: 120_000, ...options }, client => client.accountTokens.refreshCoverage.mutate(owner), true),
      sync: (owner: keys.TokenOwner, options: ApiRequestOptions = {}) =>
        checked(keys.singleTokenSyncResult, { timeoutMs: 120_000, ...options }, client => client.accountTokens.sync.mutate(owner), true),
      syncAll: (options: ApiRequestOptions = {}) =>
        checked(taskReceiptSchema, options, client => client.accountTokens.syncAll.mutate({}), true),
      openRouter: async (input: Input<typeof keys.openRouterCommand>, options: ApiRequestOptions = {}) => {
        const result = await checked(keys.openRouterResult, { timeoutMs: 60_000, ...options },
          client => client.accountTokens.openRouter.mutate(input), input.action !== 'list');
        if (input.action === 'list' ? !('items' in result) : !('item' in result)) throw new Error('结果未确认，请刷新列表核对');
        return result;
      },
    },
    downstreamKeys: {
      list: (options: ApiRequestOptions = {}) =>
        checked(keys.downstreamListResult, options, client => client.downstreamKeys.list.query()),
      readSecret: (id: number, options: ApiRequestOptions = {}) =>
        secret(id, options, client => client.downstreamKeys.readSecret.mutate({ id })),
      create: (input: Input<typeof keys.downstreamCreate>, options: ApiRequestOptions = {}) =>
        checked(keys.maskedDownstreamKeySchema, options, client => client.downstreamKeys.create.mutate(input), true),
      edit: (id: number, patch: Input<typeof keys.downstreamEdit>['patch'], options: ApiRequestOptions = {}) =>
        checked(keys.maskedDownstreamKeySchema, options, client => client.downstreamKeys.edit.mutate({ id, patch }), true),
      batch: (input: Input<typeof keys.downstreamKeyBatchSchema>, options: ApiRequestOptions = {}) =>
        checked(keys.keyBatchResultForIds(input.ids), options, client => client.downstreamKeys.batch.mutate(input), true),
      summary: async (input: Input<typeof keys.keySummaryInput>, options: ApiRequestOptions = {}) => {
        const result = await checked(keys.keySummaryResult, options, client => client.downstreamKeys.summary.query(input));
        if (result.range !== input.range) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
        return result;
      },
      trend: async (input: Input<typeof keys.keyTrendInput>, options: ApiRequestOptions = {}) => {
        const result = await checked(keys.keyTrendResult, options, client => client.downstreamKeys.trend.query(input));
        if (result.id !== input.id || result.range !== input.range) throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
        return result;
      },
    },
  };
}
