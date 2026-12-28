import { useCallback, useDeferredValue, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate, type Location } from 'react-router-dom';
import { releaseBack } from './leaving';

/** 值为 null 或 undefined 时去掉这个参数，空字符串照写。 */
export type AddressPatch = Record<string, string | number | null | undefined>;

interface Entry {
  search: string;
  state: unknown;
}

/** 已经写出去、还没渲染出来的地址。跟着原来的地址走，换了地址就作废。 */
const written = new WeakMap<Location, Entry>();
/** 正在从这条历史退回上一条。退到以后补上 search，再做这期间的修改。 */
const returning = new WeakMap<Location, {
  search: string;
  then: { change: AddressPatch; push: boolean }[];
  after?: () => void;
}>();
/** 还在输入、没写进地址的搜索词。别的修改要带上它一起写。 */
const typing = new Set<() => void>();

function withChange(search: string, change: AddressPatch): string {
  const params = new URLSearchParams(search);
  for (const [name, value] of Object.entries(change)) {
    if (value === null || value === undefined) params.delete(name);
    else params.set(name, String(value));
  }
  return params.toString();
}

const without = (names: readonly string[]): AddressPatch => Object.fromEntries(names.map((name) => [name, null]));

/** 打开抽屉时多记的那条历史带着这个标记，关闭时退回去，历史里不留空的一步。 */
export const isDrawer = (state: unknown): boolean =>
  typeof state === 'object' && state !== null && 'drawer' in state;

/** 面板先收起，浏览器的后退可能还没走完。等这一步落定，才继续保存前选好的跳转。 */
export function afterDrawerClose(location: Location, go: () => void) {
  const trip = returning.get(location);
  if (trip) trip.after = go;
  else go();
}

/**
 * 地址里的查询参数。筛选、搜索、页码和打开的抽屉都放在这里，刷新、分享和后退回来时保持不变。
 * 一次操作连着改几处时，后一次接着前一次的结果改，不会互相覆盖。
 */
export function useAddress() {
  const location = useLocation();
  const navigate = useNavigate();
  const current = useRef(location);
  const mounted = useRef(false);
  /** 抽屉一按关闭就收起，不等历史退回去。 */
  const [closed, setClosed] = useState<Location | null>(null);

  const write = useCallback(
    (entry: Entry, push: boolean) => {
      written.set(current.current, entry);
      void navigate({ search: entry.search }, { replace: !push, state: entry.state });
    },
    [navigate],
  );

  /** 返回地址有没有变。push 时多记一条历史，后退就回到改之前。 */
  const patch = useCallback(
    (change: AddressPatch, { push = false } = {}): boolean => {
      if (!mounted.current) return false;
      for (const flush of typing) flush();
      const trip = returning.get(current.current);
      if (trip) {
        trip.then.push({ change, push });
        return true;
      }
      const base = written.get(current.current) ?? current.current;
      const search = withChange(base.search, change);
      if (!push && search === withChange(base.search, {})) return false;
      write({ search, state: push ? { drawer: true } : base.state }, push);
      return true;
    },
    [write],
  );

  useLayoutEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useLayoutEffect(() => {
    const from = current.current;
    current.current = location;
    const trip = from === location ? undefined : returning.get(from);
    if (!trip) return;
    returning.delete(from);
    if (location.pathname !== from.pathname) return;
    // 开着抽屉时改过筛选的，退回来以后保留新的筛选。
    if (trip.search !== withChange(location.search, {})) write({ search: trip.search, state: location.state }, false);
    for (const { change, push } of trip.then) patch(change, { push });
    // 其他 useAddress 也要先更新 current，才能在新地址上打开下一条。
    if (trip.after) queueMicrotask(trip.after);
  }, [location, patch, write]);

  /** 打开抽屉。已经开着时换成另一条，不多记历史。 */
  const openDrawer = useCallback(
    (names: readonly string[], change: AddressPatch) => {
      const params = new URLSearchParams((written.get(current.current) ?? current.current).search);
      const replacing = !returning.has(current.current) && names.some((name) => params.has(name));
      patch({ ...without(names), ...change }, { push: !replacing });
    },
    [patch],
  );

  /**
   * 关闭抽屉。prefilled 是链接里带来填表用的参数：直接打开这个链接的，一起去掉；
   * 从列表打开的，它本来就是列表的筛选，留着。
   */
  const closeDrawer = useCallback(
    (names: readonly string[], prefilled: readonly string[] = []) => {
      // 保存完再关时，用户可能已经关掉或离开了这一页，不能再退一步。
      if (!mounted.current || returning.has(current.current)) return;
      for (const flush of typing) flush();
      const from = current.current;
      const base = written.get(from) ?? from;
      const params = new URLSearchParams(base.search);
      if (!names.some((name) => params.has(name))) return;
      setClosed(from);
      releaseBack();
      if (!isDrawer(base.state)) return void patch(without([...names, ...prefilled]));
      returning.set(from, { search: withChange(base.search, without(names)), then: [] });
      void navigate(-1);
    },
    [navigate, patch],
  );

  const params = useMemo(() => new URLSearchParams(location.search), [location.search]);
  return { params, location, patch, openDrawer, closeDrawer, closing: closed === location };
}

/** 地址里的文字换成能用的值，看不懂的当作没有。 */
type ReadText = (text: string) => string | null;

/** 只认正整数的编号。 */
export const readId: ReadText = (text) => (/^[1-9]\d{0,14}$/.test(text) ? text : null);

/** 写成数组的只认这几个值，第一个是默认值，不写进地址；写成函数的由它核对；写成 null 的可以是任意文字。 */
type FilterShape = Record<string, readonly (string | null)[] | ReadText | null>;
export type FilterValues<S extends FilterShape> = {
  -readonly [K in keyof S]: S[K] extends readonly (infer V)[] ? V : string | null;
};

const fallbackOf = (rule: FilterShape[string]) => (Array.isArray(rule) ? (rule[0] as string | null) : null);

function readFilter(rule: FilterShape[string], text: string | null): string | null {
  if (rule === null || text === null) return text ?? fallbackOf(rule);
  if (typeof rule === 'function') return rule(text);
  return rule.includes(text) ? text : fallbackOf(rule);
}

/** 列表自己的筛选和排序。地址可以手改，不认识的值当作默认值；改了以后回到第一页。 */
export function useFilters<const S extends FilterShape>(shape: S) {
  const { params, patch } = useAddress();
  const values = Object.fromEntries(
    Object.entries(shape).map(([name, rule]) => [name, readFilter(rule, params.get(name))]),
  ) as FilterValues<S>;
  const set = (change: Partial<FilterValues<S>>) => {
    const next = Object.entries(change as Record<string, string | null>).map(([name, text]) => {
      const rule = shape[name] ?? null;
      const value = readFilter(rule, text);
      return [name, value === fallbackOf(rule) ? null : value];
    });
    patch({ ...Object.fromEntries(next), page: null });
  };
  return {
    values,
    /** 现在看的是哪些行：筛选、排序、搜索词和页码。它变了，刚拨过开关的行才重新归位。 */
    place: JSON.stringify([...Object.keys(shape), 'sort', 'q', 'page', 'size'].map((name) => params.get(name))),
    /** 有没有哪一项不是默认值。 */
    narrowed: Object.entries(shape).some(([name, rule]) => values[name] !== fallbackOf(rule)),
    set,
    /** 单独改一项，直接交给控件的 onChange。读的时候会核对，这里不限制取值。 */
    setter: (name: keyof S & string) => (value: string | null) =>
      set({ [name]: value } as unknown as Partial<FilterValues<S>>),
    clear: () => patch({ ...without(Object.keys(shape)), page: null }),
  };
}

/** 连续输入时停下来再写进地址。 */
const TYPING = 250;

/** 搜索框。输入的文字立即显示，稍后写进地址；从别处带着新的搜索词过来时跟着变。 */
export function useAddressQuery(name = 'q') {
  const { params, location, patch } = useAddress();
  const q = params.get(name) ?? '';
  // 只在输入比地址快时有值。
  const [typed, setTyped] = useState<string | null>(null);
  const waiting = useRef<{ from: Location; flush: () => void; timer: ReturnType<typeof setTimeout> } | null>(null);
  const cancel = useCallback(() => {
    if (!waiting.current) return;
    clearTimeout(waiting.current.timer);
    typing.delete(waiting.current.flush);
    waiting.current = null;
  }, []);
  useLayoutEffect(() => cancel, [cancel]);
  useLayoutEffect(() => {
    // 本页上一次写出的地址刚渲染出来时，保留其间的新输入。后退等外部导航仍以地址为准。
    const from = waiting.current?.from;
    if (from && from.pathname === location.pathname && written.get(from)?.search === location.search.slice(1)) return;
    cancel();
    setTyped(null);
  }, [location, cancel]);
  const text = typed ?? q;
  return {
    text,
    /** 用来筛选本页数据的搜索词，数据多时稍后跟上，不拖慢输入。 */
    needle: useDeferredValue(text),
    /** 已经写进地址的搜索词，用于请求。 */
    q,
    /** 输入的内容还没写进地址。 */
    ahead: typed !== null,
    setText: (value: string) => {
      cancel();
      setTyped(value);
      const flush = () => {
        cancel();
        if (!patch({ [name]: value || null, page: null })) setTyped(null);
      };
      if (!value) return flush();
      typing.add(flush);
      waiting.current = { from: location, flush, timer: setTimeout(flush, TYPING) };
    },
  };
}

/** 页码和每页数量。第一页和默认数量不写进地址。 */
export function usePaging(sizes: readonly number[], initialSize = sizes[0]!) {
  const { params, patch } = useAddress();
  const page = Number(params.get('page'));
  const size = Number(params.get('size'));
  return {
    page: Number.isSafeInteger(page) && page > 0 ? page : 1,
    size: sizes.includes(size) ? size : initialSize,
    setPage: useCallback((next: number) => void patch({ page: next > 1 ? next : null }), [patch]),
    setSize: (next: number) => void patch({ size: next === initialSize ? null : next, page: null }),
  };
}

/** 地址里的抽屉。打开后按后退就是关闭，names 里任何一个参数在地址里都算开着。 */
export function useDrawerAddress(names: readonly string[]) {
  const { params, closing, openDrawer, closeDrawer } = useAddress();
  const key = names.join();
  return {
    params,
    isOpen: !closing && names.some((name) => params.has(name)),
    open: useCallback((change: AddressPatch) => openDrawer(key.split(','), change), [key, openDrawer]),
    close: useCallback(() => closeDrawer(key.split(',')), [key, closeDrawer]),
  };
}
