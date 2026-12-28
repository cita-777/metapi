/**
 * 保存排成一队，一次只发一个。
 * 连接、站点和令牌每改一次，服务器就重建一次路由；两次重建同时进行，会把同一条通道写两遍。
 * 界面先显示结果，不等排队。
 */
const saves: (() => Promise<void>)[] = [];
const reads: (() => Promise<void>)[] = [];
let working = false;

/** 还有改动没保存完，这时关掉标签页先问一声。 */
const ask = (event: BeforeUnloadEvent) => event.preventDefault();

async function work() {
  if (working) return;
  working = true;
  while (saves.length > 0 || reads.length > 0) {
    if (saves[0]) {
      await saves[0]();
      saves.shift();
      if (saves.length === 0) window.removeEventListener('beforeunload', ask);
    } else await reads.shift()?.();
  }
  working = false;
}

/** 轮到时才开始做。behind 用于读取模型这类慢的事，新来的保存总是排在它前面。 */
export function inTurn<T>(job: () => Promise<T>, { behind = false } = {}): Promise<T> {
  return new Promise((resolve, reject) => {
    (behind ? reads : saves).push(async () => {
      try {
        resolve(await job());
      } catch (error) {
        reject(error);
      }
    });
    if (!behind) window.addEventListener('beforeunload', ask);
    void work();
  });
}
