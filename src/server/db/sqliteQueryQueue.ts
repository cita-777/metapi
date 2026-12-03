/** SQLite 的事务与事务外查询共用同一个先进先出执行队列。 */
export function createSqliteQueryQueue() {
  let tail: Promise<unknown> = Promise.resolve();
  return <R>(operation: () => Promise<R> | R): Promise<R> => {
    const pending = tail.then(operation);
    tail = pending.catch(() => {});
    return pending;
  };
}
