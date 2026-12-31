import { randomUUID } from 'node:crypto';
import { eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import type { OpenRouterKey, OpenRouterKeyAction, OpenRouterKeyResult, OpenRouterKeyScope } from '../../shared/managementResources.js';
import { readModelKeyLinks, recordModelKeyLink } from './managedModelKeyService.js';
import { getProxyUrlFromExtraConfig, hasOauthProvider, isApiKeyConnection } from './accountExtraConfig.js';
import { refreshAccountIdentityCoverage, ResourceIdentityError } from './accountIdentityService.js';
import { AccountUpdateConflictError, lockAccountIdentity } from './accountIdentityTransaction.js';
import { isAccountTokenCurrentIdentity } from './accountTokenModelPolicy.js';
import {
  AccountTokenSyncBusyError, insertManualAccountTokenForDatabase, isReadyAccountToken, repairDefaultTokenForDatabase,
  tokenVersionWhere, updateManualAccountToken, withAccountTokenSyncLock,
} from './accountTokenService.js';
import { verifyModelKey } from './accountTokenVerification.js';
import { getAdapter } from './platforms/index.js';
import { OpenRouterAdapter, openRouterKeyHash, OpenRouterRequestError, type RemoteKey, unknownKeyResult } from './platforms/openrouter.js';
import { withAccountProxyOverride } from './siteProxy.js';
import { requireUnchangedSite } from './siteWriteScope.js';
import { invalidateTokenRouterCache } from './tokenRouter.js';

type Account = typeof schema.accounts.$inferSelect;
type Site = typeof schema.sites.$inferSelect;
type Token = typeof schema.accountTokens.$inferSelect;
type Owner = { account: Account; site: Site; adapter: OpenRouterAdapter; scope: string };
type Target = Pick<RemoteKey, 'hash' | 'workspace' | 'name' | 'nameFingerprint'>;
type Command = OpenRouterKeyScope & OpenRouterKeyAction;
type CheckedKeys = Map<string, RemoteKey | null | undefined>;

export class OpenRouterKeyRefreshError extends ResourceIdentityError {}

const stale = () => new ResourceIdentityError(409, '连接或上游 Key 已变更，请重新打开列表');
const protectedKey = () => new ResourceIdentityError(400, '不能在这里修改当前管理 Key');

// 只向浏览器发放短期引用。服务端保留这次实际读到的目标，不接受客户端指定的 hash。
const snapshots = new Map<string, { expires: number; scope: string; targets: Target[] }>();
function remember(scope: string, keys: RemoteKey[]) {
  const now = Date.now();
  for (const [id, entry] of snapshots) {
    if (entry.expires <= now || snapshots.size >= 64) snapshots.delete(id);
  }
  const id = randomUUID();
  snapshots.set(id, {
    expires: now + 15 * 60_000, scope,
    targets: keys.map(({ hash, name, workspace, nameFingerprint }) => ({ hash, name, workspace, nameFingerprint })),
  });
  return id;
}

function resolveTarget(scope: string, ref: string) {
  const [id, position] = ref.split('.');
  const entry = snapshots.get(id);
  const target = entry?.targets[Number(position)];
  if (!entry || !target || entry.expires <= Date.now() || entry.scope !== scope || ref !== id + '.' + Number(position)) throw stale();
  return target;
}

async function readOwner(command: OpenRouterKeyScope, expectedScope?: string): Promise<Owner> {
  const row = await db.select().from(schema.accounts).innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, command.accountId)).get();
  if (!row || row.sites.id !== command.siteId || row.accounts.identityRevision !== command.expectedIdentityRevision) throw stale();
  const { accounts: account, sites: site } = row;
  const adapter = getAdapter(site.platform);
  if (!(adapter instanceof OpenRouterAdapter) || hasOauthProvider(account) || isApiKeyConnection(account)
    || !account.accessToken?.trim() || site.status !== 'active' || account.status !== 'active') throw stale();
  const scope = openRouterKeyHash(JSON.stringify([site.id, site.url, account.id, account.identityRevision, account.accessToken]));
  if (expectedScope && expectedScope !== scope) throw stale();
  return { site, account, adapter, scope };
}

async function currentTokens(database: typeof db, account: Account) {
  const rows: Token[] = await database.select().from(schema.accountTokens).where(eq(schema.accountTokens.accountId, account.id)).all();
  return rows.filter((row) => isAccountTokenCurrentIdentity(row, account) && isReadyAccountToken(row) && row.token);
}

function expiredAt(key: RemoteKey, now: number) {
  return key.expiresAt !== null && Date.parse(key.expiresAt) <= now;
}

function project(key: RemoteKey, ref: string, local: OpenRouterKey['local'], checkedAt: number): OpenRouterKey {
  const { hash: _hash, workspace: _workspace, nameFingerprint: _nameFingerprint, ...fields } = key;
  return { ...fields, ref, local, expired: expiredAt(key, checkedAt) };
}

async function lockOwner(tx: typeof db, { account, site }: Owner) {
  await requireUnchangedSite(tx, site, 'active');
  const current = await lockAccountIdentity(tx, account.id, account.identityRevision);
  if (current.siteId !== site.id || current.accessToken !== account.accessToken || current.status !== 'active') throw stale();
  return current;
}

// 上游状态只会收紧选路资格。恢复上游不代替用户打开本地开关。
async function reconcile(owner: Owner, keys: CheckedKeys) {
  const local = new Map<string, OpenRouterKey['local']>();
  const { localChanged, checkedAt } = await db.transaction(async (tx: typeof db) => {
    const current = await lockOwner(tx, owner);
    const linked = await readModelKeyLinks(tx, current);
    const rows = await currentTokens(tx, current);
    // 翻页、补查单条和等锁都可能跨过到期时间。展示和本地开关使用同一时刻。
    const checkedAt = Date.now();
    const unavailable = new Set<string>();
    for (const [hash, key] of keys) {
      if (!key || key.disabled || expiredAt(key, checkedAt)) unavailable.add(hash);
    }
    let changed = false;
    for (const row of rows) {
      const hash = openRouterKeyHash(row.token);
      if (keys.get(hash) && !linked(row.id, hash)) await recordModelKeyLink(tx, current, row.id, hash);
      if (unavailable.has(hash) && (row.enabled || row.isDefault)) {
        const result = await tx.update(schema.accountTokens).set({
          enabled: false, isDefault: false, revision: row.revision + 1, updatedAt: new Date().toISOString(),
        }).where(tokenVersionWhere(row)).run();
        if (result.changes !== 1) throw stale();
        changed = true;
      }
      if (row.enabled && !unavailable.has(hash)) local.set(hash, 'enabled');
      else if (!local.has(hash)) local.set(hash, 'disabled');
    }
    if (current.apiToken && unavailable.has(openRouterKeyHash(current.apiToken))) changed = true;
    if (changed) await repairDefaultTokenForDatabase(current.id, tx);
    return { localChanged: changed, checkedAt };
  });
  if (localChanged) invalidateTokenRouterCache();
  return { local, localChanged, checkedAt };
}

// 分页未命中不能证明删除。只对登记过且仍与当前完整值吻合的记录再查单条。
async function checkMissing({ account, site, adapter }: Owner, keys: RemoteKey[]) {
  const checked: CheckedKeys = new Map(keys.map((key) => [key.hash, key]));
  const linked = await readModelKeyLinks(db, account);
  for (const row of await currentTokens(db, account)) {
    const hash = openRouterKeyHash(row.token);
    if (!row.enabled || checked.has(hash) || !linked(row.id, hash)) continue;
    checked.set(hash, await adapter.managedKey(site.url, account.accessToken, hash, 'GET'));
  }
  return checked;
}

// 手动恢复也须遵守已经确认的上游停用状态。只查曾经关联的单条，不触发全量同步。
async function requireLinkedKeyAvailable(account: Account, token: Token, site: Site) {
  const adapter = getAdapter(site.platform);
  if (!(adapter instanceof OpenRouterAdapter)) throw stale();
  const hash = openRouterKeyHash(token.token);
  const linked = await readModelKeyLinks(db, account);
  if (!linked(token.id, hash)) return;
  if (site.status !== 'active' || !account.accessToken || hash === openRouterKeyHash(account.accessToken)) throw stale();
  const key = await withAccountProxyOverride(getProxyUrlFromExtraConfig(account.extraConfig),
    () => adapter.managedKey(site.url, account.accessToken, hash, 'GET')).catch(() => {
    throw new ResourceIdentityError(409, '无法确认上游 Key 状态，请刷新列表核对');
  });
  if (!key || key.disabled || expiredAt(key, Date.now())) throw new ResourceIdentityError(409, '上游 Key 不存在、已停用或已过期');
}

// 与上游启停、删除共用账号队列，核对和写入之间不能插入另一项上游操作。
export function restoreOpenRouterToken(
  account: Account, token: Token, site: Site, updates: Partial<typeof schema.accountTokens.$inferInsert>, isDefault?: boolean,
) {
  return withAccountTokenSyncLock(account.id, async () => {
    await requireLinkedKeyAvailable(account, token, site);
    return updateManualAccountToken(account, token, updates, isDefault, site);
  });
}

async function execute(owner: Owner, input: Command): Promise<OpenRouterKeyResult> {
  const { site, account, adapter, scope } = owner;
  const management = account.accessToken;
  if (input.action === 'list') {
    const keys = await adapter.listManagedKeys(site.url, management);
    const { local, localChanged, checkedAt } = await reconcile(owner, await checkMissing(owner, keys));
    const id = remember(scope, keys);
    const items = keys.map((key, index) => project(key, id + '.' + index, local.get(key.hash) ?? null, checkedAt));
    return { items, localChanged };
  }

  const { ref } = input;
  const { hash, workspace, name, nameFingerprint } = resolveTarget(scope, ref);
  if (hash === openRouterKeyHash(management)) throw protectedKey();
  if (input.action === 'use' && openRouterKeyHash(input.token) !== hash) {
    throw new ResourceIdentityError(400, '完整模型 Key 与所选上游 Key 不匹配');
  }

  const selected = await adapter.managedKey(site.url, management, hash, 'GET');
  let key: RemoteKey | null | undefined;
  if (selected) {
    if (selected.workspace !== workspace || (input.action === 'delete' && selected.nameFingerprint !== nameFingerprint)) throw stale();
    if (input.action === 'use') {
      if (selected.disabled || expiredAt(selected, Date.now())) throw new ResourceIdentityError(400, '上游 Key 已停用或过期');
      try {
        await verifyModelKey(site, input.token, getProxyUrlFromExtraConfig(account.extraConfig));
      } catch (error) {
        if (error instanceof OpenRouterRequestError) throw error;
        throw new ResourceIdentityError(400, 'OpenRouter Key 验证失败');
      }
      const checkedAt = await db.transaction(async (tx: typeof db) => {
        const current = await lockOwner(tx, owner);
        if ((await currentTokens(tx, current)).some((row) => row.token === input.token)) throw stale();
        const now = Date.now();
        if (expiredAt(selected, now)) throw new ResourceIdentityError(400, '上游 Key 已停用或过期');
        const { id: tokenId } = await insertManualAccountTokenForDatabase(current, { token: input.token, name, modelAllowlist: null }, tx);
        await recordModelKeyLink(tx, current, tokenId, hash);
        return now;
      });
      invalidateTokenRouterCache();
      return { item: project(selected, ref, 'enabled', checkedAt), localChanged: true };
    }
    // 远端读取不占用数据库事务。紧邻提交再复核一次，写后在本地事务里复核。
    await readOwner(input, scope);
    key = input.action === 'delete'
      ? await adapter.managedKey(site.url, management, hash, 'DELETE')
      : await adapter.managedKey(site.url, management, hash, 'PATCH', input.changes);
  }
  const { local, localChanged, checkedAt } = await reconcile(owner, new Map([[hash, key]])).catch((error: unknown) => {
    if (key === undefined) throw error;
    throw new OpenRouterKeyRefreshError(409, '上游操作已完成，本地状态未同步，请刷新列表核对');
  });
  return { item: key ? project(key, ref, local.get(hash) ?? null, checkedAt) : null, missing: key === undefined, localChanged };
}

export async function manageOpenRouterKeys(input: Command) {
  try {
    const result = await withAccountTokenSyncLock(input.accountId, async () => {
      const owner = await readOwner(input);
      return withAccountProxyOverride(getProxyUrlFromExtraConfig(owner.account.extraConfig), () => execute(owner, input));
    });
    // 发现模型也会使用账号同步锁，先释放锁再刷新。
    if (input.action === 'use' && 'item' in result && result.item) {
      const refreshed = await refreshAccountIdentityCoverage(input.accountId, input.expectedIdentityRevision).catch(() => null);
      if (!refreshed?.success) result.warning = '模型 Key 已保存，模型或路由刷新未完成，请单独刷新模型';
    }
    return result;
  } catch (error) {
    if (error instanceof ResourceIdentityError) throw error;
    if (error instanceof AccountUpdateConflictError) throw stale();
    if (error instanceof AccountTokenSyncBusyError) throw new ResourceIdentityError(409, error.message);
    if (error instanceof OpenRouterRequestError && !error.unconfirmed) throw new ResourceIdentityError(502, error.message);
    if (input.action === 'list') throw new ResourceIdentityError(502, '无法读取上游 Key，请刷新列表核对');
    throw new OpenRouterKeyRefreshError(502, unknownKeyResult);
  }
}
