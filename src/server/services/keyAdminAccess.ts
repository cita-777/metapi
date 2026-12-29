import type { z } from 'zod';
import { keyBatchResultForIds, keySecretSchema, type KeyBatchOutcome } from '../../shared/keyAdminContracts.js';

const failures = {
  invalid_input: [400, '请求参数无效'],
  forbidden: [403, '当前身份无权读取密钥'],
  not_found: [404, '记录不存在'],
  duplicate: [409, 'API key 已存在'],
  conflict: [409, '连接身份或令牌已变更，请重新读取'],
  busy: [409, '这个账号正在新建或同步令牌，请稍后再试'],
  masked_pending: [409, '请先补全令牌'],
  disabled: [422, '停用的令牌不能设为默认'],
  unsupported: [422, '不支持的操作'],
  verification_failed: [422, '令牌归属或可用性验证失败'],
  tag_limit: [422, '追加后每个密钥最多保留 20 个标签'],
  upstream_failed: [502, '请求上游失败'],
  unavailable: [500, '读取失败，请稍后再试'],
  unconfirmed: [500, '未能确认操作结果，请先核对，勿重复提交'],
} as const;

export class KeyAdminError extends Error {
  readonly statusCode: number;

  constructor(readonly code: keyof typeof failures) {
    super(failures[code][1]);
    this.statusCode = failures[code][0];
  }
}

export function parseKeyInput<T>(schema: z.ZodType<T>, input: unknown): T {
  const parsed = schema.safeParse(input);
  if (!parsed.success) throw new KeyAdminError('invalid_input');
  return parsed.data;
}

// 驱动异常可能携带 SQL 参数，上游错误也可能原样回显凭据。
export async function readKeyData<T>(read: () => Promise<T>) {
  try {
    return await read();
  } catch (error) {
    if (error instanceof KeyAdminError) throw error;
    throw new KeyAdminError('unavailable');
  }
}

type SecretTarget = { kind: 'accountToken' | 'downstreamKey'; id: number };
/** 仅由服务端请求上下文提供。权限检查须绑定本次请求的管理身份。 */
export type SecretReadAccess = {
  canReadSecret(target: SecretTarget): boolean;
  preventCaching(): void;
};

export function readKeySecret(target: SecretTarget, access: SecretReadAccess, read: () => Promise<string>) {
  return readKeyData(async () => {
    if (!access || access.canReadSecret(target) !== true) throw new KeyAdminError('forbidden');
    access.preventCaching();
    const value = await read();
    if (access.canReadSecret(target) !== true) throw new KeyAdminError('forbidden');
    return keySecretSchema.parse({ id: target.id, value });
  });
}

export async function runKeyBatch(
  ids: number[],
  apply: (id: number) => Promise<'updated' | 'unchanged'>,
  signal?: AbortSignal,
) {
  const outcomes: KeyBatchOutcome[] = [];
  for (const id of new Set(ids)) {
    if (signal?.aborted) {
      outcomes.push({ id, status: 'cancelled' });
      continue;
    }
    try {
      outcomes.push({ id, status: await apply(id) });
    } catch (error) {
      const { code, message } = error instanceof KeyAdminError ? error : new KeyAdminError('unconfirmed');
      outcomes.push({ id, status: code === 'unconfirmed' ? 'unconfirmed' : 'failed', code, message });
    }
  }
  return keyBatchResultForIds(ids).parse({ outcomes });
}
