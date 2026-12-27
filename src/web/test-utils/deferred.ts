/** 测试决定请求何时返回，便于复现关闭弹窗和多次读取交错。 */
export function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}
