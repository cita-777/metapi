import {
  createContext,
  isValidElement,
  Suspense,
  useContext,
  useDeferredValue,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { AnimatePresence, usePresence } from 'motion/react';
import { Undocked } from './dock';

/** 弹层的样子。样子相同的占同一个位置，才能原地接替。 */
type Look = 'sheet' | 'dialog';
interface Shell {
  look: Look;
  replacing: boolean;
  remove?: (() => void) | null;
}
/** 这一组里开着的外壳，和刚开始退场的、是什么时候开始的。 */
interface Shells {
  open: Set<Shell>;
  leaving: Map<Shell, number>;
}
/** 关上一个马上又开一个，例如保存完接着看下一条，也算原地接替。 */
const SOON = 160;
const Host = createContext<Shells | null>(null);

/**
 * 页面的抽屉和对话框放在这里，按条件写就行。关上时播完退场再卸载；
 * 从一个直接换到另一个时外壳留在原处，只换里面的内容。
 */
export function Drawers({ children }: { children: ReactNode }) {
  const [host] = useState<Shells>(() => ({ open: new Set(), leaving: new Map() }));
  const wanted = (Array.isArray(children) ? (children as ReactNode[]) : [children]).flatMap((drawer, slot) =>
    isValidElement(drawer) ? [{ drawer, name: `${slot}:${drawer.key ?? ''}` }] : [],
  );
  // 新打开的那个代码还没下载完时，原来的先留在屏幕上，到了再一起换。
  const ready = useDeferredValue(wanted.map(({ name }) => name).join('\n')).split('\n');
  const last = useRef(wanted);
  const shown = wanted.every(({ name }) => ready.includes(name))
    ? wanted
    : last.current.map((old) => wanted.find(({ name }) => name === old.name) ?? old);
  // 每次打开都是新的一份：退场还没播完又打开同一条时，不接着用刚才放弃的草稿。
  const [opened, setOpened] = useState({ ids: new Map<string, number>(), count: 0 });
  if (shown.length !== opened.ids.size || shown.some(({ name }) => !opened.ids.has(name))) {
    let { count } = opened;
    setOpened({ ids: new Map(shown.map(({ name }) => [name, opened.ids.get(name) ?? ++count])), count });
  }
  useLayoutEffect(() => {
    last.current = shown;
    for (const [shell, since] of host.leaving) {
      const taken = [...host.open].some((next) => next.replacing && next.look === shell.look);
      // 位置已经被接住，原来的不用再滑出去。
      if (taken) shell.remove?.();
      if (taken || performance.now() - since > SOON) host.leaving.delete(shell);
    }
  });
  return (
    <Host value={host}>
      <Suspense fallback={null}>
        <AnimatePresence>
          {shown.map(({ drawer, name }) => (
            <Place key={`${name}#${opened.ids.get(name)}`}>{drawer}</Place>
          ))}
        </AnimatePresence>
      </Suspense>
    </Host>
  );
}

const Place = ({ children }: { children: ReactNode }) => children;

/**
 * 给弹层外壳用。present 交给弹层的 open，变成 false 就开始退场；
 * 内容里放一个 <Leave then={remove} />，退场播完、内容卸载时才真正移除。
 */
export function useShell(look: Look = 'sheet') {
  const host = useContext(Host);
  const [present, remove] = usePresence();
  /** 接替同一位置的上一个，不用再滑入。 */
  const [replacing] = useState(
    () =>
      host !== null &&
      ([...host.open].some((shell) => shell.look === look) ||
        [...host.leaving].some(([shell, since]) => shell.look === look && performance.now() - since < SOON)),
  );
  useLayoutEffect(() => {
    if (!host) return;
    const shell = { look, replacing, remove };
    if (present) host.open.add(shell);
    else host.leaving.set(shell, performance.now());
    return () => {
      host.open.delete(shell);
      host.leaving.delete(shell);
    };
  }, [host, look, present, remove, replacing]);
  return { present, replacing, remove };
}

export function Leave({ then }: { then?: (() => void) | null }) {
  const latest = useRef(then);
  useLayoutEffect(() => {
    latest.current = then;
  });
  useEffect(() => () => latest.current?.(), []);
  return null;
}

/** 弹层内容里再打开的抽屉叠在上面，不算接替外面这一个，也不停到页面旁边。 */
export function InnerDrawers({ children }: { children: ReactNode }) {
  return (
    <Host value={null}>
      <Undocked>{children}</Undocked>
    </Host>
  );
}
