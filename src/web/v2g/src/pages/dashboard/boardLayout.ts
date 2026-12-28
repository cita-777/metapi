import type { LampState } from '@/components/shared/Lamps';

/** 总机的三列。一次请求从密钥出发，穿过模型，接到连接。 */
export const SIDES = ['key', 'model', 'connection'] as const;
export type Side = (typeof SIDES)[number];

/** 放不下的几个合成一个插座时用的编号。 */
export const REST = '…';

export interface Call {
  id: number;
  lamp: LampState;
  /** 三端各插在哪个插座上。没有选到通道的请求没有连接。 */
  plugs: Readonly<Record<'key' | 'model', string> & Record<'connection', string | null>>;
}

export interface Socket {
  side: Side;
  id: string;
  /** 插在上面的请求，新的在上。 */
  calls: readonly number[];
  /** 合起来的都是谁，次数多的在前。 */
  merged: readonly { id: string; calls: number }[];
  top: number;
  height: number;
}

export interface Thread {
  id: number;
  lamp: LampState;
  /** 依次是密钥、模型左侧、模型右侧、连接上的高度。没有选到通道时没有最后一个。 */
  at: readonly [number, number, number, number | null];
}

export interface Board {
  height: number;
  /** 相邻两条线的间距。 */
  pitch: number;
  /** 线在自己那一格里从上往下多远。 */
  inset: number;
  sockets: Readonly<Record<Side, readonly Socket[]>>;
  threads: readonly Thread[];
}

export interface BoardSize {
  /** 一列最多几个插座。 */
  limit: number;
  /** 插座至少多高，放得下一行名称。 */
  slot: number;
  /** 插座之间至少隔多远。 */
  gap: number;
  /** 模型块上下各留多少，线才不会从圆角里露出来。 */
  pad: number;
  minHeight: number;
  maxHeight: number;
  /** 屏幕上最小的一格是多少像素：普通屏幕 1，高分辨率屏幕 0.5。 */
  grain: number;
}

/** 间距是整格的倍数，每根线才一样锐利；否则密的地方会出现条纹。 */
const PITCHES = [4, 3.5, 3, 2.5, 2, 1.5, 1, 0.5];
/** 空出来的地方平分到插座之间，隔得太远就不再拉开。 */
const MAX_GAP = 44;

type Seat = Pick<Socket, 'id' | 'merged'> & { calls: Call[] };

function seatsOf(calls: readonly Call[], side: Side, limit: number): Seat[] {
  const seats = new Map<string, Seat>();
  for (const call of calls) {
    const id = call.plugs[side];
    if (id === null) continue;
    const seat = seats.get(id);
    if (seat) seat.calls.push(call);
    else seats.set(id, { id, calls: [call], merged: [] });
  }
  const ranked = [...seats.values()].sort((a, b) => b.calls.length - a.calls.length);
  if (ranked.length <= limit) return ranked;
  const rest = ranked.slice(limit - 1);
  return [
    ...ranked.slice(0, limit - 1),
    {
      id: REST,
      calls: rest.flatMap((seat) => seat.calls),
      merged: rest.map((seat) => ({ id: seat.id, calls: seat.calls.length })),
    },
  ];
}

/** 原来就在的保持先后，新来的插到它该在的位置，合起来的放最后。每次刷新时线才不会来回跳。 */
function settle(seats: readonly Seat[], before: readonly string[]): Seat[] {
  const byId = new Map(seats.map((seat) => [seat.id, seat]));
  const order = before.filter((id) => byId.has(id));
  seats.forEach(({ id }, index) => {
    if (order.includes(id)) return;
    const next = seats.slice(index + 1).find((seat) => order.includes(seat.id));
    order.splice(next ? order.indexOf(next.id) : order.length, 0, id);
  });
  return [...order.filter((id) => id !== REST), ...order.filter((id) => id === REST)].map((id) => byId.get(id)!);
}

/** 每条线在这一列插在第几个插座上。 */
function seating(seats: readonly Seat[]): Map<number, number> {
  return new Map(seats.flatMap((seat, index) => seat.calls.map((call) => [call.id, index] as const)));
}

const mean = (values: readonly number[]) => values.reduce((sum, value) => sum + value, 0) / values.length;

/** 按另一端的位置排，线少交叉。 */
function follow(seats: readonly Seat[], neighbour: ReadonlyMap<number, number>): Seat[] {
  const place = new Map(seats.map((seat) => [seat, mean(seat.calls.map((call) => neighbour.get(call.id) ?? 0))]));
  return [...seats].sort((a, b) => place.get(a)! - place.get(b)!);
}

/** 排出每个插座和每条线的位置。`before` 是上一次的结果，用来保持先后。 */
export function arrange(calls: readonly Call[], size: BoardSize, before?: Board | null): Board {
  const { limit, slot, gap, pad, minHeight, maxHeight, grain } = size;
  const orderOf = (side: Side) => before?.sockets[side].map((socket) => socket.id) ?? [];
  const keys = settle(seatsOf(calls, 'key', limit), orderOf('key'));
  const atKey = seating(keys);
  const models = settle(follow(seatsOf(calls, 'model', limit), atKey), orderOf('model'));
  const atModel = seating(models);
  const connections = settle(follow(seatsOf(calls, 'connection', limit), atModel), orderOf('connection'));
  const atConnection = seating(connections);
  const columns: Record<Side, Seat[]> = { key: keys, model: models, connection: connections };

  const tall = (side: Side, seat: Seat, pitch: number) =>
    Math.max(slot, seat.calls.length * pitch + (side === 'model' ? pad * 2 : 0));
  const filledBy = (side: Side, pitch: number) => columns[side].reduce((sum, seat) => sum + tall(side, seat, pitch), 0);
  const need = (pitch: number) =>
    Math.max(...SIDES.map((side) => filledBy(side, pitch) + gap * Math.max(0, columns[side].length - 1)));
  const pitches = PITCHES.filter((candidate) => candidate % grain === 0);
  const pitch = pitches.find((candidate) => need(candidate) <= maxHeight) ?? pitches.at(-1)!;
  const height = Math.max(minHeight, Math.ceil(need(pitch)));
  // 线宽 1 像素，画在格子正中、又正好盖住整格像素的地方。
  const inset = Math.max(0, Math.floor((pitch - 1) / 2 / grain) * grain) + 0.5;

  // 同一对插座之间的线，两端都按时间排，才会平行。没有接到连接的排在最下面。
  const newest = (a: Call, b: Call) => b.id - a.id;
  const by = (place: ReadonlyMap<number, number>) => (a: Call, b: Call) =>
    (place.get(a.id) ?? Infinity) - (place.get(b.id) ?? Infinity) || newest(a, b);

  const sockets = {} as Record<Side, Socket[]>;
  const ends = { key: new Map<number, number>(), into: new Map<number, number>(), out: new Map<number, number>(), connection: new Map<number, number>() };
  const string = (seat: Seat, top: number, room: number, order: (a: Call, b: Call) => number, into: Map<number, number>) => {
    const start = top + Math.floor((room - seat.calls.length * pitch) / 2);
    [...seat.calls].sort(order).forEach((call, rank) => into.set(call.id, start + rank * pitch + inset));
  };
  for (const side of SIDES) {
    const column = columns[side];
    const filled = filledBy(side, pitch);
    const between = column.length > 1 ? Math.min(MAX_GAP, (height - filled) / (column.length - 1)) : 0;
    let top = (height - filled - between * (column.length - 1)) / 2;
    sockets[side] = column.map((seat) => {
      const room = tall(side, seat, pitch);
      const start = Math.round(top);
      top += room + between;
      if (side === 'key') string(seat, start, room, by(atModel), ends.key);
      else if (side === 'model') {
        string(seat, start, room, by(atKey), ends.into);
        string(seat, start, room, by(atConnection), ends.out);
      } else string(seat, start, room, by(atModel), ends.connection);
      return {
        side,
        id: seat.id,
        calls: seat.calls.map((call) => call.id),
        merged: seat.merged,
        top: start,
        height: room,
      };
    });
  }
  return {
    height,
    pitch,
    inset,
    sockets,
    threads: calls.map(({ id, lamp }) => ({
      id,
      lamp,
      at: [ends.key.get(id)!, ends.into.get(id)!, ends.out.get(id)!, ends.connection.get(id) ?? null],
    })),
  };
}

/** 三列插座左右两边的位置。 */
export interface Columns {
  /** 依次是密钥的右边、模型的左边和右边、连接的左边。 */
  x: readonly [number, number, number, number];
}

const curve = (x0: number, y0: number, x1: number, y1: number) => {
  const mid = (x0 + x1) / 2;
  return `C${mid} ${y0} ${mid} ${y1} ${x1} ${y1}`;
};

/** 没有接到连接的线垂在半空，悬着的一头离模型多远。 */
const LOOSE = { across: 34, down: 30 };

/** 一条线从头到尾一笔画完。 */
export function threadPath({ at: [y0, y1, y2, y3] }: Thread, { x: [x0, x1, x2, x3] }: Columns): string {
  const start = `M${x0} ${y0}${curve(x0, y0, x1, y1)}L${x2} ${y2}`;
  if (y3 !== null) return `${start}${curve(x2, y2, x3, y3)}`;
  const { across, down } = LOOSE;
  return `${start}C${x2 + across * 0.7} ${y2} ${x2 + across} ${y2 + down * 0.3} ${x2 + across} ${y2 + down}`;
}

/** 从左端 u=0 到右端 u=1，这条曲线在 u 处的高度。横向是 1.5t−1.5t²+t³，纵向是 3t²−2t³。 */
function heightAt(u: number, from: number, to: number): number {
  let low = 0;
  let high = 1;
  for (let step = 0; step < 12; step += 1) {
    const t = (low + high) / 2;
    if (1.5 * t - 1.5 * t * t + t * t * t < u) low = t;
    else high = t;
  }
  const t = (low + high) / 2;
  return from + (to - from) * t * t * (3 - 2 * t);
}

/** 离指针最近的一条线。超过 `reach` 像素就算没有指到。 */
export function nearest(
  threads: readonly Thread[],
  { x: [x0, x1, x2, x3] }: Columns,
  point: { x: number; y: number },
  reach: number,
): Thread | null {
  const left = point.x >= x0 && point.x <= x1;
  if (!left && !(point.x >= x2 && point.x <= x3)) return null;
  const u = left ? (point.x - x0) / (x1 - x0) : (point.x - x2) / (x3 - x2);
  let best: Thread | null = null;
  let distance = reach;
  for (const thread of threads) {
    const [y0, y1, y2, y3] = thread.at;
    if (!left && y3 === null) continue;
    const y = left ? heightAt(u, y0, y1) : heightAt(u, y2, y3!);
    const away = Math.abs(y - point.y);
    if (away < distance) {
      distance = away;
      best = thread;
    }
  }
  return best;
}
