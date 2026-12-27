/** 停在“还没做完”的地方，调用 finish 才放行。 */
export function pause<T = void>() {
  let finish!: (value: T) => void;
  const done = new Promise<T>((resolve) => {
    finish = resolve;
  });
  return { done, finish };
}
