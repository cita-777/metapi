/**
 * 后退会关掉抽屉。表单改过没保存时，先问一句再走。
 *
 * 浏览器通知后退时地址已经变了，所以抢在路由前面接住，把历史推回原位，等用户决定。
 */
interface Guard {
  ask: () => void;
  /** 表单所在的那条历史。 */
  at: number | null;
}

const guards: Guard[] = [];

/** 路由在每条历史里记了它的序号，相减就是退了几步。 */
function indexOf(state: unknown): number | null {
  const index = typeof state === 'object' && state !== null && 'idx' in state ? state.idx : null;
  return typeof index === 'number' ? index : null;
}

function intercept(event: PopStateEvent) {
  const guard = guards.at(-1);
  const to = indexOf(event.state);
  // 去了不是路由写的地址，算不出该推回几步，照常放行。
  if (!guard || guard.at === null || to === null) return;
  event.stopImmediatePropagation();
  // 相等就是刚推回来的这一次。
  if (to === guard.at) return;
  window.history.go(guard.at - to);
  guard.ask();
}

/**
 * 开始接住后退。必须在路由渲染之前调用一次：
 * window 上的监听按登记的先后执行，`capture` 也抢不到先登记的前面。
 */
export function watchBack(): void {
  window.addEventListener('popstate', intercept);
}

/** 表单改过以后调用，返回的函数取消守卫。用户按后退时留在原地，改为调用 ask。 */
export function guardBack(ask: () => void): () => void {
  const guard: Guard = { ask, at: indexOf(window.history.state) };
  guards.push(guard);
  return () => {
    const index = guards.indexOf(guard);
    if (index >= 0) guards.splice(index, 1);
  };
}

/** 保存成功或已经确认放弃，由代码后退时调用，不再拦。 */
export function releaseBack(): void {
  guards.length = 0;
}
