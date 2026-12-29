import { makeBatchResult, type BatchOutcome } from '../../../../shared/batchWrite';

export const rpc = <T>(data: T) => Response.json({ result: { data } });

export const rebuilt = rpc({
  models: 0, createdRoutes: 0, createdChannels: 0, removedChannels: 0, removedRoutes: 0,
  rebuiltPatternRoutes: 0, patternRouteCreatedChannels: 0, patternRouteRemovedChannels: 0,
});

export const updated = (id: number): BatchOutcome => ({ id, write: 'updated', sync: 'notRequired' });

export function receipt(items: BatchOutcome[], retryRouteIds: number[] = []) {
  return { result: makeBatchResult(items.map(item => item.id), items), retryRouteIds };
}

export const saved = ({ body }: { body: { id: number } }) =>
  rpc({ ...receipt([updated(body.id)]), updatedAt: '2026-01-02T00:00:00.000Z' });
export const savedChannels = ({ body }: { body: { updates: { id: number }[] } }) =>
  rpc(receipt(body.updates.map(row => updated(row.id))));
