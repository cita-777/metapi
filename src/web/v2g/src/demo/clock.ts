const HOUR = 3_600_000;
export const DAY = 24 * HOUR;

/** 演示数据的时间都从同一个时刻推出，日期和整点按给定时区划分。 */
export function createDemoClock(now: number, timezone: string) {
  const dates = new Intl.DateTimeFormat('en-CA', { timeZone: timezone, year: 'numeric', month: '2-digit', day: '2-digit' });
  const times = new Intl.DateTimeFormat('en-GB', {
    timeZone: timezone, hourCycle: 'h23', hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
  const dayOf = (time: number) => dates.format(time);
  /** 当天已经过去的毫秒数。 */
  const sinceMidnight = (time: number) => {
    const [hour, minute, second] = times.format(time).split(':').map(Number);
    return ((hour * 60 + minute) * 60 + second) * 1000 + (((time % 1000) + 1000) % 1000);
  };
  const dayStarts = new Map<string, number>();
  const startOfDay = (time: number): number => {
    const day = dayOf(time);
    let start = dayStarts.get(day);
    if (start === undefined) {
      start = time - sinceMidnight(time);
      // 当天切换过夏令时，上面的结果会偏一小时。
      const drift = sinceMidnight(start);
      start += drift > DAY / 2 ? DAY - drift : -drift;
      dayStarts.set(day, start);
    }
    return start;
  };
  return {
    now,
    timezone,
    dayOf,
    startOfDay,
    startOfHour: (time: number) => time - (sinceMidnight(time) % HOUR),
    iso: (time: number) => new Date(time).toISOString(),
    /** 最近几天每天固定时刻的时间点，从新到旧，不包含还没到的。 */
    daily(days: number, offset: number): number[] {
      const starts = [startOfDay(now)];
      while (starts.length < days) starts.push(startOfDay(starts[starts.length - 1] - DAY / 2));
      return starts.map((start) => start + offset).filter((time) => time <= now);
    },
  };
}

export type DemoClock = ReturnType<typeof createDemoClock>;

/** 用时才计算，之后一直返回同一份结果。 */
export function lazy<T>(build: () => T): () => T {
  let cached: { value: T } | undefined;
  return () => (cached ??= { value: build() }).value;
}
