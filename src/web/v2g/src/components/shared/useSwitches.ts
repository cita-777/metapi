import { useCallback, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { ApiRequestOptions } from '../../../../api';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { isAbortError } from '../../../../components/useAsyncResource';
import { invalidateDomains, type DomainId } from '@/app/domainResources';
import { toast, type FailedThing } from '@/components/ui/toast';
import { inTurn } from './inTurn';
import type { Failure } from './RowFailure';

type Id = number | string;

export interface FailedItem {
  id: Id;
  message: string;
}

interface Mark<T> {
  /** 拨动之前的样子。换筛选之前，这一行还按它排序和归类，不从手底下跑掉。 */
  was?: T;
  /** 拨到的值，保存以后读到新数据为止都显示它。 */
  to?: boolean;
  /** true 为正在保存，false 为已有结果。只跟着其他开关变化的行没有这个标记。 */
  saving?: boolean;
  /** 保存完成时手里的那份数据，换了新的一份就以新的为准。 */
  until?: unknown;
  failed?: { on: boolean; error: string | Error };
}

export interface SwitchOptions<T extends { id: Id }> {
  /** 读到的数组。它换了一份，才算读到了新数据。 */
  rows: readonly T[];
  /** rows 是由别的数据算出来的、切换语言也会重算时，传入读到的那份数据，按它换没换来判断。 */
  source?: unknown;
  /** 别处刚做的改动带来的样子，例如站点停用后它的连接也停用。读到新数据之前先按它显示。 */
  implied?: (row: T) => T;
  isOn: (row: T) => boolean;
  /** 拨动以后这条记录的样子。 */
  turn: (row: T, on: boolean) => T;
  nameOf: (row: T) => string;
  /** 不能这样拨的原因，一次拨几行时逐个核对。 */
  blocked?: (row: T, on: boolean) => string | undefined;
  /** 刚拨动、还没显示出来时先做的事，例如让跟着变的记录也留在原处。 */
  onFlip?: (rows: readonly T[]) => void;
  /** 返回没保存上的几条；全都没保存上时抛出原因。 */
  save: (rows: T[], on: boolean, options: ApiRequestOptions) => Promise<readonly FailedItem[] | void>;
  /** 写入需要用户拨动时的版本。排队期间不能借用后来读到的版本提交。 */
  keepSelectedVersion?: boolean;
  /** 服务器一次最多收几条。超过时分几次保存。 */
  atOnce?: number;
  /** 整批请求抛错后停止提交，收到逐条失败的回执仍可继续。 */
  stopOnError?: boolean;
  /** 保存好以后接着做的事，例如给刚启用的连接读取模型。 */
  onSaved?: (rows: T[], on: boolean) => void;
  domains: readonly DomainId[];
  /** 另一组开关还在保存同一份数据时，可以交给它在最后统一刷新。 */
  shouldRefresh?: () => boolean;
  /** 当前的筛选、排序和页码。变了以后，各行才按现在的值重新归位。 */
  view: string;
  /** 开关在抽屉里时，是哪一个抽屉。换了或关了以后，没保存上的原因改用提示说明。 */
  drawer?: string;
}

export interface Flipped<T> {
  /** 会话变了，不再更新选择和提示。 */
  aborted: boolean;
  /** 已确认符合要求的行，原来就是的也算，做完之前又拨走的不算。 */
  done: T[];
  failed: (FailedThing & { row: T })[];
}

interface Pending<T> {
  stop?: AbortSignal;
  on: boolean;
  /** 同向的单项操作并入批量后，失败只在批量结果里提示一次。 */
  batch: boolean;
  receipt?: Promise<Flipped<T>['failed'] | undefined>;
}

const failureTitle = (on: boolean) => (on ? '没有启用' : '没有停用');

const readOf = ({ source, rows }: { source?: unknown; rows: unknown }) => source ?? rows;

function targetOf<T>(mark: Mark<T> | undefined, source: unknown) {
  return mark?.until === undefined || mark.until === source ? mark?.to : undefined;
}

/** 跟着其他开关临时显示的状态不算保存回执。 */
function savedOn<T extends { id: Id }>(row: T, marks: ReadonlyMap<Id, Mark<T>>, options: SwitchOptions<T>) {
  const mark = marks.get(row.id);
  return (!mark?.saving ? targetOf(mark, readOf(options)) : undefined) ?? options.isOn(row);
}

/** 套上拨动结果。没有拨过，或者已经读到新数据时，就是读到的样子。 */
function present<T extends { id: Id }>(row: T, marks: ReadonlyMap<Id, Mark<T>>, options: SwitchOptions<T>): T {
  const { implied, isOn, turn } = options;
  const to = targetOf(marks.get(row.id), readOf(options));
  const base = implied?.(row) ?? row;
  return to === undefined || to === isOn(base) ? base : turn(base, to);
}

/** 同一条记录换成刚读到的那份，已经读不到的用原来的。 */
function newest<T extends { id: Id }>(targets: readonly T[], rows: readonly T[]): T[] {
  const byId = new Map(rows.map((row) => [row.id, row]));
  return targets.map((row) => byId.get(row.id) ?? row);
}

/**
 * 列表里的开关。一拨就显示结果，保存排在后面；没保存上的弹回去，把原因写在这一行。
 * 连着拨几次只保存最后一次，离开页面也会继续保存。
 */
export function useSwitches<T extends { id: Id }>(options: SwitchOptions<T>) {
  const { rows, source, implied, isOn, view } = options;
  const beginBatchNotice = useBatchNotice();
  const [marks, setMarks] = useState<ReadonlyMap<Id, Mark<T>>>(new Map());
  const live = useRef({
    marks,
    options,
    mounted: false,
    /** 还没有结束的拨动。 */
    open: 0,
    /** 每一行最后一次拨动，之前的不再发送。 */
    latest: new Map<Id, Pending<T>>(),
    /** 只在同一次读取内复用服务器上的值。上次没有保存成功时说不准，不记。 */
    saved: new Map<Id, { source: unknown; on: boolean }>(),
  });

  useLayoutEffect(() => {
    live.current.options = options;
  });
  useLayoutEffect(() => {
    const { current } = live;
    current.mounted = true;
    return () => {
      current.mounted = false;
    };
  }, []);

  const change = useCallback((edit: (marks: Map<Id, Mark<T>>) => void) => {
    const next = new Map(live.current.marks);
    edit(next);
    live.current.marks = next;
    setMarks(next);
  }, []);

  useLayoutEffect(() => {
    if (live.current.marks.size === 0) return;
    change((next) => {
      for (const [id, mark] of next) {
        if (mark.to === undefined) next.delete(id);
        else next.set(id, { ...mark, was: undefined });
      }
    });
  }, [view, change]);

  /** 退出登录以后剩下的不再保存，也没有结果可说，返回 undefined。 */
  const save = useCallback(
    async (targets: readonly T[], mine: Pending<T>): Promise<Flipped<T>['failed'] | undefined> => {
      const { current } = live;
      const session = getAuthSession();
      const { on } = mine;
      const isMine = ({ id }: T) => current.latest.get(id) === mine;
      current.options.onFlip?.(targets);
      change((next) => {
        for (const row of targets) {
          const before = present(row, next, current.options);
          if (!current.latest.has(row.id))
            current.saved.set(row.id, { source: readOf(current.options), on: savedOn(row, next, current.options) });
          current.latest.set(row.id, mine);
          next.set(row.id, { was: next.get(row.id)?.was ?? before, to: on, saving: true });
        }
      });
      current.open += 1;
      /** 保存之前服务器上的值，和没保存上的原因。 */
      const results = new Map<Id, { back?: boolean; error?: string | Error }>();
      await inTurn(async () => {
        const due = targets.filter(isMine);
        const { atOnce = due.length } = current.options;
        for (let from = 0; from < due.length && isCurrentAuthSession(session); from += atOnce) {
          // 等上一批时，后面的行可能已经被拨回，或重新读到了一份新数据。
          const pending = due.slice(from, from + atOnce).filter(isMine);
          if (pending.length === 0) continue;
          if (mine.stop?.aborted) {
            for (const { id } of due.slice(from).filter(isMine))
              results.set(id, { back: current.saved.get(id)?.on, error: '已取消，尚未提交' });
            break;
          }
          const source = readOf(current.options);
          const { keepSelectedVersion } = current.options;
          const candidates = keepSelectedVersion ? pending : newest(pending, current.options.rows);
          const part = candidates.filter((row) => {
            const saved = current.saved.get(row.id);
            if (!saved) return true;
            if (saved.source === source || keepSelectedVersion) return saved.on !== on;
            // 排队时服务端的值可能变了，不能用屏幕上刚拨到的值判断。
            const latest = current.options.isOn(row);
            current.saved.set(row.id, { source, on: latest });
            return latest !== on;
          });
          if (part.length === 0) continue;
          const errors = new Map<Id, string | Error>();
          let interrupted = false;
          try {
            const failed = await current.options.save(part, on, { signal: session.signal });
            for (const { id, message } of failed ?? []) errors.set(id, message);
          } catch (error) {
            interrupted = current.options.stopOnError === true;
            for (const { id } of part) errors.set(id, error instanceof Error ? error : '操作失败');
          }
          const latestSource = readOf(current.options);
          const previous = (id: Id) => {
            const saved = current.saved.get(id);
            return saved && saved.source === latestSource ? saved.on : undefined;
          };
          for (const { id } of part) {
            const error = errors.get(id);
            results.set(id, { back: previous(id), error });
            if (error === undefined) current.saved.set(id, { source: latestSource, on });
            else current.saved.delete(id);
          }
          if (interrupted) {
            for (const { id } of due.slice(from + atOnce).filter(isMine))
              results.set(id, { back: previous(id), error: '前一批操作中断，尚未提交' });
            break;
          }
        }
      });
      // 这期间又拨过的行，以后一次为准。
      const settled = targets.filter(isMine);
      const errorOf = ({ id }: T) => results.get(id)?.error;
      current.open -= 1;
      change((next) => {
        for (const row of settled) {
          const mark = next.get(row.id);
          current.latest.delete(row.id);
          current.saved.delete(row.id);
          // 没保存上就回到服务器上的值：停用成功以后再启用、没有成功，应该显示停用。
          const to = errorOf(row) === undefined ? mark?.to : results.get(row.id)?.back;
          next.set(row.id, { was: mark?.was, to, saving: false });
        }
        // 都保存完再重新读取，读到之前继续显示拨到的值，不会闪回去。
        if (current.open > 0) return;
        for (const [id, mark] of next)
          if (mark.saving === false && mark.until === undefined)
            next.set(id, { ...mark, until: readOf(current.options) });
      });
      if (current.open === 0 && current.options.shouldRefresh?.() !== false)
        invalidateDomains(current.options.domains, session);
      if (!isCurrentAuthSession(session)) return undefined;
      // 后一次保存可能失败。已提交的改动仍要执行后续动作，只报告未被取代的失败。
      const committed = targets.filter((row) => results.has(row.id) && errorOf(row) === undefined);
      if (committed.length > 0) current.options.onSaved?.(committed, on);
      return settled.flatMap((row) => {
        const error = errorOf(row);
        return error === undefined || isAbortError(error)
          ? []
          : [{ row, name: current.options.nameOf(row), error }];
      });
    },
    [change],
  );

  const flip = useCallback((targets: readonly T[], on: boolean, stop?: AbortSignal) => {
    const mine: Pending<T> = { on, batch: false, stop };
    mine.receipt = save(targets, mine);
    return mine;
  }, [save]);

  /** 拨一行。这一行已经不在眼前时，没保存上的原因改用提示说明。 */
  const set = useCallback(
    async (row: T, on: boolean) => {
      const { current } = live;
      const { view: place, drawer } = current.options;
      const mine = flip(newest([row], current.options.rows), on);
      const failed = await mine.receipt;
      const failure = failed?.[0];
      if (!failure || mine.batch) return;
      if (current.mounted && current.options.view === place && current.options.drawer === drawer)
        change((next) => next.set(row.id, { ...next.get(row.id), failed: { on, error: failure.error } }));
      else toast.failed(failureTitle(on), failed);
    },
    [change, flip],
  );

  /** 等其他行或另一组开关保存时，已经重新拨动的行留给下一次操作。 */
  const currentResult = useCallback((result: Flipped<T>): Flipped<T> => {
    const { latest } = live.current;
    if (latest.size === 0) return result;
    return {
      ...result,
      done: result.done.filter(({ id }) => !latest.has(id)),
      failed: result.failed.filter(({ row }) => !latest.has(row.id)),
    };
  }, []);

  /** 一次拨几行，只保存和目标状态不同的记录。 */
  const setAll = useCallback(
    async (targets: readonly T[], on: boolean, stop?: AbortSignal): Promise<Flipped<T>> => {
      const { current } = live;
      const session = getAuthSession();
      const stuck = targets.flatMap((row) => {
        const error = current.options.blocked?.(row, on);
        return error ? [{ row, name: current.options.nameOf(row), error }] : [];
      });
      const free = newest(
        targets.filter((row) => !stuck.some((item) => item.row === row)),
        current.options.rows,
      );
      const pending = new Set<Pending<T>>();
      const wrong = free.filter((row) => {
        const saving = current.latest.get(row.id);
        if (saving) {
          if (saving.on !== on) return true;
          pending.add(saving);
          return false;
        }
        return savedOn(row, current.marks, current.options) !== on
          || current.options.isOn(present(row, current.marks, current.options)) !== on;
      });
      // 同向的在途操作只等回执。这组即使没有新增写入，也要和另一组的结果一起结算。
      if (wrong.length > 0) pending.add(flip(wrong, on, stop));
      for (const item of pending) item.batch = true;
      const receipts = await Promise.all([...pending].map((item) => item.receipt));
      if (!isCurrentAuthSession(session) || receipts.includes(undefined)) return { aborted: true, done: [], failed: [] };
      const picked = new Set(free.map(({ id }) => id));
      const failed = receipts.flatMap((items) => items ?? []).filter(({ row }) => picked.has(row.id));
      const missed = new Set(failed.map(({ row }) => row.id));
      const done = newest(free, current.options.rows).filter((row) =>
        !missed.has(row.id) && savedOn(row, current.marks, current.options) === on,
      );
      return currentResult({ aborted: false, done, failed: [...stuck, ...failed] });
    },
    [flip, currentResult],
  );

  /** 这几行跟着别的开关一起变，也留在原处，例如站点停用时它的连接。 */
  const hold = useCallback(
    (targets: readonly T[]) => {
      const { current } = live;
      change((next) => {
        for (const row of targets) {
          const mark = next.get(row.id);
          if (!mark?.was) next.set(row.id, { ...mark, was: present(row, next, current.options) });
        }
      });
    },
    [change],
  );

  /** 站点保存成功，服务端也已经改了这些连接。排队中的操作按这个值判断还需不需要写。 */
  const confirm = useCallback(
    (targets: readonly T[], on: boolean) => {
      const { current } = live;
      const source = readOf(current.options);
      change((next) => {
        for (const { id } of targets) {
          if (current.latest.has(id)) current.saved.set(id, { source, on });
          else next.set(id, { was: next.get(id)?.was, to: on, until: source });
        }
      });
    },
    [change],
  );

  const saving = (row?: T) => row ? marks.get(row.id)?.saving === true : live.current.open > 0;

  const placed = useCallback((row: T): T => marks.get(row.id)?.was ?? row, [marks]);

  // isOn 和 turn 只看传入的记录，换了函数也不用重算。
  const shown = useMemo(() => {
    const next = rows.map((row) => present(row, marks, options));
    return next.every((row, index) => row === rows[index]) ? rows : next;
  }, [rows, source, implied, marks]);

  return {
    /** 套上拨动结果的记录，灯、数量和变淡都按它显示。 */
    rows: shown,
    /** 排序和归类用的样子：换筛选之前，拨过的行还是拨动之前的样子，所以留在原处。 */
    placed,
    failure: (row: T): Failure | undefined => {
      const failed = marks.get(row.id)?.failed;
      // 重新读到的已经是想要的值，就不用再说没保存上。
      if (!failed || isOn(row) === failed.on) return undefined;
      return { what: failureTitle(failed.on), error: failed.error, retry: () => void set(row, failed.on) };
    },
    /** 直接交给 Switch。 */
    propsOf: (row: T) => ({
      checked: isOn(row),
      'aria-busy': saving(row) || undefined,
      onCheckedChange: (on: boolean) => void set(row, on),
    }),
    /** 拨动还没有保存完。 */
    saving,
    /** 写入回执不带新版本的页面，等保存结束后读到新数据再允许拨动。 */
    awaitingRead: (row: T) => {
      const mark = marks.get(row.id);
      return mark?.saving !== undefined && (mark.until === undefined || mark.until === readOf(options));
    },
    set,
    setAll,
    currentResult,
    beginBatchNotice,
    hold,
    confirm,
  };
}

export type Switches<T extends { id: Id }> = ReturnType<typeof useSwitches<T>>;

export interface BatchNotice {
  /** 成功了几条什么，例如“3 把密钥”，一条都没有时为空。 */
  done: string | false;
  /** 没成功的是几条什么。 */
  left: string;
  failed: readonly FailedThing[];
}

/** 每组开关只收起自己的失败明细。部分成功时，成功提示和失败明细要同时看得到。 */
function useBatchNotice() {
  const slot = useId();
  const order = useRef({ started: 0, shown: 0 });
  return (on: boolean) => {
    const session = getAuthSession();
    const attempt = ++order.current.started;
    toast.closeFailed(slot);
    return ({ done, left, failed }: BatchNotice) => {
      // 连点时，没有实际结果的那次不算；先前的回执也不能盖掉已经显示的新结果。
      if (!isCurrentAuthSession(session) || attempt < order.current.shown) return;
      order.current.shown = attempt;
      if (done) toast.success(on ? `已启用 ${done}` : `已停用 ${done}`, { id: `${slot}-done` });
      if (failed.length > 0) toast.failed(on ? `${left}没有启用` : `${left}没有停用`, failed, { id: slot });
      else toast.closeFailed(slot);
    };
  };
}

/** 一次启停几行。传入 drop 时，没成功的继续选着。 */
export async function flipPicked<T extends { id: Id }>(
  { setAll, beginBatchNotice }: Pick<Switches<T>, 'setAll' | 'beginBatchNotice'>,
  picked: readonly T[],
  on: boolean,
  /** 几条什么，例如“3 把密钥”。 */
  thing: (count: number) => string,
  drop?: (ids: readonly string[]) => void,
  stop?: AbortSignal,
) {
  const tellFlipped = beginBatchNotice(on);
  const { aborted, done, failed } = await setAll(picked, on, stop);
  const count = done.length;
  // 做完之前又拨了回去，以后一次的结果为准。
  if (aborted || count + failed.length === 0) return;
  drop?.(done.map(({ id }) => String(id)));
  tellFlipped({
    done: count > 0 && thing(count),
    left: thing(failed.length),
    failed,
  });
}
