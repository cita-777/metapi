// 所有运行时设置写入共用同一条进程内队列。一次失败只返回给调用方，不阻断后续保存。
let pending = Promise.resolve();

export function serializeRuntimeSettingsWrite<T>(operation: () => Promise<T>): Promise<T> {
  const result = pending.then(operation);
  pending = result.then(() => undefined, () => undefined);
  return result;
}
