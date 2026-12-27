import { useCallback, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { ApiRequestOptions } from '../../../../api';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { isAbortError } from '../../../../components/useAsyncResource';
import { invalidateDomains, type DomainId } from '@/app/domainResources';
import { toast, type FailedThing, type UndoResult } from '@/components/ui/toast';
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
  /** 服务器一次最多收几条。超过时分几次保存，哪一次没成功只算那一次的。 */
  atOnce?: number;
  /** 保存好以后接着做的事，例如给刚启用的连接读取模型。 */
  onSaved?: (rows: T[], on: boolean) => void;
  domains: readonly DomainId[];
  /** 当前的筛选、排序和页码。变了以后，各行才按现在的值重新归位。 */
  view: string;
  /** 开关在抽屉里时，是哪一个抽屉。换了或关了以后，没保存上的原因改用提示说明。 */
  drawer?: string;
}

export interface Flipped<T> {
  /** 会话变了，旧操作不能再影响新会话。 */
  aborted: boolean;
  /** 这次保存成功的，还是改动之前的样子。拨过去又拨回来、没有保存过的不算。 */
  done: T[];
  /** 现在有几条是要的值，原来就是的也算；做完之前又拨走的不算。 */
  count: number;
  /** 做完之前已被其他操作取代的行数。 */
  superseded: number;
  failed: (FailedThing & { row: T })[];
}

export interface SwitchWriteOptions<T extends { id: Id }> {
  anyway?: boolean;
  save?: SwitchOptions<T>['save'];
}

/** 一次操作独享的保存与撤销，可以把这次保存的回执留给它自己的撤销。 */
export interface BatchWrites<T extends { id: Id }> {
  save: SwitchOptions<T>['save'];
  undo: SwitchOptions<T>['save'];
}

const undone = (on: boolean) => (on ? '没有启用' : '没有停用');

const readOf = ({ source, rows }: { source?: unknown; rows: unknown }) => source ?? rows;

/** 套上拨动结果。没有拨过，或者已经读到新数据时，就是读到的样子。 */
function present<T extends { id: Id }>(row: T, marks: ReadonlyMap<Id, Mark<T>>, options: SwitchOptions<T>): T {
  const { implied, isOn, turn } = options;
  const mark = marks.get(row.id);
  const to = mark?.until === undefined || mark.until === readOf(options) ? mark?.to : undefined;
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
  const [marks, setMarks] = useState<ReadonlyMap<Id, Mark<T>>>(new Map());
  const live = useRef({
    marks,
    options,
    mounted: false,
    /** 还没有结束的拨动。 */
    open: 0,
    /** 每一行最后一次拨动，之前的不再发送。 */
    latest: new Map<Id, object>(),
    /** 拨动结束也保留版本，让旧的撤销能识别后来的决定。 */
    versions: new Map<Id, number>(),
    /** 只在同一次读取内复用服务器上的值。上次没有保存成功时说不准，不记。 */
    saved: new Map<Id, { source: unknown; on: boolean }>(),
  });
  const versionOf = useCallback((id: Id) => live.current.versions.get(id) ?? 0, []);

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
  const flip = useCallback(
    async (
      targets: readonly T[],
      on: boolean,
      { anyway, save }: SwitchWriteOptions<T> = {},
    ): Promise<Pick<Flipped<T>, 'done' | 'failed'> | undefined> => {
      const { current } = live;
      const session = getAuthSession();
      const mine = {};
      const isMine = ({ id }: T) => current.latest.get(id) === mine;
      current.options.onFlip?.(targets);
      change((next) => {
        for (const row of targets) {
          const before = present(row, next, current.options);
          if (anyway) current.saved.delete(row.id);
          else if (!current.latest.has(row.id))
            current.saved.set(row.id, { source: readOf(current.options), on: current.options.isOn(before) });
          current.versions.set(row.id, versionOf(row.id) + 1);
          current.latest.set(row.id, mine);
          next.set(row.id, { was: next.get(row.id)?.was ?? before, to: on, saving: true });
        }
      });
      current.open += 1;
      /** 真的发出去保存了的：之前服务器上的值，和没保存上的原因。 */
      const sent = new Map<Id, { back?: boolean; error?: string | Error }>();
      await inTurn(async () => {
        const due = targets.filter(isMine);
        const { atOnce = due.length } = current.options;
        for (let from = 0; from < due.length && isCurrentAuthSession(session); from += atOnce) {
          // 等上一批时，后面的行可能已经被拨回，或重新读到了一份新数据。
          const pending = due.slice(from, from + atOnce).filter(isMine);
          if (pending.length === 0) continue;
          const source = readOf(current.options);
          const part = newest(pending, current.options.rows).filter((row) => {
            const saved = current.saved.get(row.id);
            if (!saved) return true;
            if (saved.source === source) return saved.on !== on;
            // 排队时服务端的值可能变了，不能用屏幕上刚拨到的值判断。
            const latest = current.options.isOn(row);
            current.saved.set(row.id, { source, on: latest });
            return latest !== on;
          });
          if (part.length === 0) continue;
          const errors = new Map<Id, string | Error>();
          try {
            const failed = await (save ?? current.options.save)(part, on, { signal: session.signal });
            for (const { id, message } of failed ?? []) errors.set(id, message);
          } catch (error) {
            for (const { id } of part) errors.set(id, error instanceof Error ? error : '操作失败');
          }
          const latestSource = readOf(current.options);
          for (const { id } of part) {
            const error = errors.get(id);
            const previous = current.saved.get(id);
            sent.set(id, { back: previous && previous.source === latestSource ? previous.on : undefined, error });
            if (error === undefined) current.saved.set(id, { source: latestSource, on });
            else current.saved.delete(id);
          }
        }
      });
      // 这期间又拨过的行，以后一次为准。
      const settled = targets.filter(isMine);
      const errorOf = ({ id }: T) => sent.get(id)?.error;
      current.open -= 1;
      change((next) => {
        for (const row of settled) {
          const mark = next.get(row.id);
          current.latest.delete(row.id);
          current.saved.delete(row.id);
          // 没保存上就回到服务器上的值：停用成功以后再启用、没有成功，应该显示停用。
          next.set(
            row.id,
            errorOf(row) === undefined ? { ...mark, saving: false } : { was: mark?.was, to: sent.get(row.id)?.back },
          );
        }
        // 都保存完再重新读取，读到之前继续显示拨到的值，不会闪回去。
        if (current.open > 0) return;
        for (const [id, mark] of next)
          if (mark.to !== undefined && mark.until === undefined)
            next.set(id, { ...mark, until: readOf(current.options) });
      });
      if (current.open === 0) invalidateDomains(current.options.domains, session);
      if (!isCurrentAuthSession(session)) return undefined;
      // 后一次保存可能失败。已提交的改动仍要执行后续动作，只有未被取代的才算进提示和撤销。
      const saved = (row: T) => sent.has(row.id) && errorOf(row) === undefined;
      const committed = targets.filter(saved);
      if (committed.length > 0) current.options.onSaved?.(committed, on);
      return {
        done: settled.filter(saved),
        failed: settled.flatMap((row) => {
          const error = errorOf(row);
          return error === undefined || isAbortError(error)
            ? []
            : [{ row, name: current.options.nameOf(row), error }];
        }),
      };
    },
    [change, versionOf],
  );

  /** 拨一行。这一行已经不在眼前时，没保存上的原因改用提示说明。 */
  const set = useCallback(
    async (row: T, on: boolean) => {
      const { current } = live;
      const { view: place, drawer } = current.options;
      const { failed = [] } = (await flip([row], on)) ?? {};
      const [failure] = failed;
      if (!failure) return;
      if (current.mounted && current.options.view === place && current.options.drawer === drawer)
        change((next) => next.set(row.id, { ...next.get(row.id), failed: { on, error: failure.error } }));
      else toast.failed(undone(on), failed);
    },
    [change, flip],
  );

  /**
   * 一次拨几行，只动和目标不同的，所以撤销时不会碰到原来就是这样的。
   * 服务器会跟着别的开关改掉这几行时传 anyway，不管现在显示的是什么都保存一次。
   */
  const setAll = useCallback(
    async (targets: readonly T[], on: boolean, write: SwitchWriteOptions<T> = {}): Promise<Flipped<T>> => {
      const { current } = live;
      const stuck = targets.flatMap((row) => {
        const error = current.options.blocked?.(row, on);
        return error ? [{ row, name: current.options.nameOf(row), error }] : [];
      });
      const now = (row: T) => present(row, current.marks, current.options);
      const free = newest(
        targets.filter((row) => !stuck.some((item) => item.row === row)),
        current.options.rows,
      );
      const wrong = write.anyway ? free : free.filter((row) => current.options.isOn(now(row)) !== on);
      const flipped = wrong.length > 0 ? await flip(wrong, on, write) : { done: [], failed: [] };
      if (!flipped) return { aborted: true, done: [], count: 0, superseded: 0, failed: [] };
      const { done, failed } = flipped;
      const missed = new Set(failed.map(({ row }) => row.id));
      const count = free.filter((row) =>
        !missed.has(row.id) && !current.latest.has(row.id) && current.options.isOn(now(row)) === on,
      ).length;
      return {
        aborted: false,
        done,
        count,
        superseded: free.length - count - failed.length,
        failed: [...stuck, ...failed],
      };
    },
    [flip],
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

  const saving = (row: T) => marks.get(row.id)?.saving === true;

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
      return { what: undone(failed.on), error: failed.error, retry: () => void set(row, failed.on) };
    },
    /** 直接交给 Switch。 */
    propsOf: (row: T) => ({
      checked: isOn(row),
      'aria-busy': saving(row) || undefined,
      onCheckedChange: (on: boolean) => void set(row, on),
    }),
    /** 拨动还没有保存完。 */
    saving,
    versionOf,
    set,
    setAll,
    hold,
  };
}

export type Switches<T extends { id: Id }> = ReturnType<typeof useSwitches<T>>;

type Restore = () => Promise<Flipped<unknown>[]>;

/** 一次撤销可能同时恢复站点和连接。提示可以跨页面保留，但不能跨登录会话。 */
function undoInSession(restore: Restore) {
  const session = getAuthSession();
  return async (): Promise<UndoResult> => {
    if (!isCurrentAuthSession(session)) return { aborted: true };
    const results = await restore();
    if (!isCurrentAuthSession(session) || results.some(({ aborted }) => aborted)) return { aborted: true };
    return {
      aborted: false,
      failed: results.flatMap(({ failed }) => failed),
      restored: results.some(({ done }) => done.length > 0),
      // 点撤销之前就已经恢复的行计入 count，但没有实际写入。
      superseded: results.some(({ superseded, count, done }) => superseded > 0 || count > done.length),
    };
  };
}

/** 说明一次启停几条的结果：成功的可以撤销，没成功的逐个写明原因。 */
export function tellFlipped(
  on: boolean,
  {
    done,
    undo,
    left,
    failed,
  }: {
    /** 成功了几条什么，例如“3 把密钥”，一条都没有时为空。 */
    done: string | false;
    /** 只恢复这次改动的，逐组返回恢复结果。没有改动时不传。 */
    undo?: Restore | false;
    /** 没成功的是几条什么。 */
    left: string;
    failed: readonly FailedThing[];
  },
) {
  if (done) toast.success(on ? `已启用 ${done}` : `已停用 ${done}`, { undo: undo ? undoInSession(undo) : undefined });
  if (failed.length > 0) toast.failed(on ? `${left}没有启用` : `${left}没有停用`, failed);
}

/** 一次启停几行，成功的可以撤销。传入 drop 时，没成功的继续选着。 */
export async function flipPicked<T extends { id: Id }>(
  { setAll, versionOf }: Pick<Switches<T>, 'setAll' | 'versionOf'>,
  picked: readonly T[],
  on: boolean,
  /** 几条什么，例如“3 把密钥”。 */
  thing: (count: number) => string,
  drop?: (ids: readonly string[]) => void,
  writes?: BatchWrites<T>,
) {
  const { done, count, failed } = await setAll(picked, on, { save: writes?.save });
  // 做完之前又拨了回去，以后一次的结果为准。
  if (count + failed.length === 0) return;
  const versions = new Map(done.map(({ id }) => [id, versionOf(id)]));
  const undo = async () => {
    const still = done.filter(({ id }) => versionOf(id) === versions.get(id));
    const skipped = done.length - still.length;
    if (still.length === 0) return [{ aborted: false, done: [], count: 0, superseded: skipped, failed: [] }];
    const restored = await setAll(still, !on, { save: writes?.undo });
    restored.superseded += skipped;
    return [restored];
  };
  const missed = new Set(failed.map(({ row }) => row.id));
  drop?.(picked.filter(({ id }) => !missed.has(id)).map(({ id }) => String(id)));
  tellFlipped(on, {
    done: count > 0 && thing(count),
    undo: done.length > 0 && undo,
    left: thing(failed.length),
    failed,
  });
}
