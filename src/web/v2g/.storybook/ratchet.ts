import type { Finding } from './invariants';

export type Scenario = { storyId: string; viewport: string; theme: string; palette: string };
export type Entry = Omit<Scenario, 'palette'> & Pick<Finding, 'rule' | 'path'>;
export type Violation = Scenario & Finding;
export type Measurement = Scenario & {
  checks: number;
  textCount: number;
  boxCount: number;
  findings: Finding[];
};

// 配色只切换色值。手动抽查其他配色也与同一组布局键比较。
export function key({ storyId, viewport, theme, rule, path }: Entry) {
  return JSON.stringify([storyId, viewport, theme, rule, path]);
}

export function compare(baseline: Entry[], actual: Violation[]) {
  const oldKeys = new Set(baseline.map(key));
  const currentKeys = new Set(actual.map(key));
  if (oldKeys.size !== baseline.length || currentKeys.size !== actual.length) {
    throw new Error('布局记录重复，请核对 story id 和元素路径');
  }
  return {
    added: actual.filter(item => !oldKeys.has(key(item))),
    removed: baseline.filter(item => !currentKeys.has(key(item))),
    retained: baseline.filter(item => currentKeys.has(key(item))),
  };
}
