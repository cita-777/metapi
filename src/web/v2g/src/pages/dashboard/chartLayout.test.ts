import { expect, it } from 'vitest';
import { compactAlluvialStages, compactHierarchyLabel } from './chartLayout';

it('移动流向标题缩短，保留阶段顺序和未知自定义名称', () => {
  const labels: Record<string, string> = { 平台: 'Platform', 厂商: 'Provider', 结果: 'Result', 站点: 'Site', 其他: 'Other' };
  const t = (label: string) => labels[label] ?? label;
  expect(compactAlluvialStages(['上游平台', '模型厂商', '请求结果'], true, t)).toEqual(['Platform', 'Provider', 'Result']);
  expect(compactAlluvialStages(['模型厂商', '上游平台', '历史站点'], true, t)).toEqual(['Provider', 'Platform', 'Site']);
  expect(compactAlluvialStages(['自定义阶段', '上游平台'], false, t)).toEqual(['自定义阶段', '上游平台']);
  expect(compactHierarchyLabel('通义千问', true, t)).toBe('Qwen');
  expect(compactHierarchyLabel('其他厂商', true, t)).toBe('Other');
});
