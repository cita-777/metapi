export type Scenario = 'Normal' | 'ExtremeNumbers' | 'LongText' | 'Empty' | 'Loading' | 'Error';

export const generatedAt = '2026-01-15T08:00:00.000Z';
const unbroken = 'InferenceCluster0123456789'.repeat(5);

export function sample(scenario: Scenario, index = 0) {
  const long = scenario === 'LongText';
  const extreme = scenario === 'ExtremeNumbers';
  const n = index + 1;
  return {
    site: long ? `星云样本站点 AP-East 中英混排 ${unbroken}${n}` : `星云站点 ${n}`,
    model: long ? `Nebula推理模型${unbroken}${n}` : `nebula-chat-${n}`,
    route: long ? `跨区路由 Route ${unbroken}备用${n}` : `对话路由 ${n}`,
    tokens: Math.floor((extreme ? 1e12 : 48200) / n),
    amount: (extreme ? 999_999_999.99 : 28.56) / n,
    unitPrice: extreme ? 0.12345678901234567 : 0.042,
  };
}

export function rows(scenario: Scenario) {
  if (scenario === 'Loading' || scenario === 'Error' || scenario === 'Empty') return [];
  return Array.from({ length: 6 }, (_, i) => sample(scenario, i));
}

export function yuan(value: number) {
  return '¥' + value.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}
