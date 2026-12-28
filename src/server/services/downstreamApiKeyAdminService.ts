import { eq } from 'drizzle-orm';
import {
  downstreamKeyBatchSchema, downstreamKeyTargetSchema, maskedDownstreamKeySchema,
} from '../../shared/keyAdminContracts.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { hideCredentialEchoes } from './credentialDisplayText.js';
import { listDownstreamApiKeys, normalizeTagsInput, toDownstreamApiKeyPolicyView, toMaskedDownstreamApiKeyView, toPersistenceJson } from './downstreamApiKeyService.js';
import { KeyAdminError, parseKeyInput, readKeyData, readKeySecret, runKeyBatch, type SecretReadAccess } from './keyAdminAccess.js';

export function listAdminDownstreamKeys() {
  return readKeyData(async () => (await listDownstreamApiKeys()).map((key) => {
    const hide = hideCredentialEchoes(key.key);
    return maskedDownstreamKeySchema.parse({
      ...toMaskedDownstreamApiKeyView(key),
      name: hide(key.name), description: key.description && hide(key.description),
      groupName: key.groupName && hide(key.groupName), tags: key.tags.map(hide), supportedModels: key.supportedModels.map(hide),
    });
  }));
}

export async function readDownstreamKeySecret(input: unknown, access: SecretReadAccess) {
  const { id } = parseKeyInput(downstreamKeyTargetSchema, input);
  return readKeySecret({ kind: 'downstreamKey', id }, access, async () => {
    const row = await db.select({ key: schema.downstreamApiKeys.key }).from(schema.downstreamApiKeys)
      .where(eq(schema.downstreamApiKeys.id, id)).get();
    if (!row) throw new KeyAdminError('not_found');
    return row.key;
  });
}

export async function maintainDownstreamKeys(input: unknown, signal?: AbortSignal) {
  const command = parseKeyInput(downstreamKeyBatchSchema, input);
  const keys = schema.downstreamApiKeys;
  // 每个 ID 独立提交。追加标签必须基于加锁后的值，且不能把旧的用量或策略写回去。
  return runKeyBatch(command.ids, (id) => db.transaction(async (tx: typeof db) => {
    const where = eq(keys.id, id);
    const query = tx.select().from(keys).where(where);
    const row = await (runtimeDbDialect === 'sqlite' ? query : query.for('update')).get();
    if (!row) throw new KeyAdminError('not_found');
    if (command.action === 'delete') {
      const deleted = await tx.delete(keys).where(where).run();
      if (deleted.changes !== 1) throw new KeyAdminError('unconfirmed');
      return 'updated';
    }

    const patch: Partial<typeof keys.$inferInsert> = {};
    if (command.action === 'resetUsage') {
      if (row.usedCost === 0 && row.usedRequests === 0) return 'unchanged';
      patch.usedCost = 0;
      patch.usedRequests = 0;
    } else if (command.action === 'updateMetadata') {
      const current = toDownstreamApiKeyPolicyView(row);
      if (command.groupOperation === 'set' && current.groupName !== command.groupName) patch.groupName = command.groupName;
      if (command.groupOperation === 'clear' && row.groupName !== null) patch.groupName = null;
      if (command.tagOperation === 'append') {
        const tags = new Map(current.tags.map((tag) => [tag.toLowerCase(), tag]));
        for (const tag of normalizeTagsInput(command.tags)) tags.set(tag.toLowerCase(), tag);
        if (tags.size > 20) throw new KeyAdminError('tag_limit');
        const next = toPersistenceJson([...tags.values()]);
        if (row.tags !== next) patch.tags = next;
      }
      if (!Object.keys(patch).length) return 'unchanged';
    } else {
      patch.enabled = command.action === 'enable';
      if (row.enabled === patch.enabled) return 'unchanged';
    }
    const updated = await tx.update(keys).set({ ...patch, updatedAt: new Date().toISOString() }).where(where).run();
    if (updated.changes !== 1) throw new KeyAdminError('unconfirmed');
    return 'updated';
  }), signal);
}
