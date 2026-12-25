import { describe, expect, it } from 'vitest';
import { enumLabels, enumLabelText, enumOptions, resolveEnumLabel, resolveProviderLabel, type EnumKind } from './enumLabels';

describe('后端枚举的显示边界', () => {
  it.each(Object.keys(enumLabels) as EnumKind[])('%s 的已知值有显示文案，过滤值保持原样', (kind) => {
    const values = Object.keys(enumLabels[kind]);
    const options = enumOptions(kind, values);
    expect(options.map((option) => option.value)).toEqual(values);
    for (const option of options) {
      expect(option.label).not.toBe(option.value);
      expect(option.translate).toBe(true);
    }
  });

  it.each(['future_code', '新枚举_v3', '__proto__', 'constructor', 'toString', ' success '])('未知值 %s 原样保留且不翻译', (value) => {
    const label = resolveEnumLabel('requestStatus', value);
    expect(label).toEqual({ label: value, translate: false, tone: 'secondary' });
    expect(enumLabelText(label, () => 'Untranslated')).toBe(value);
  });

  it.each([null, undefined, ''])('缺测 %s 与未识别的枚举值分开处理', (value) => {
    expect(resolveEnumLabel('accessType', value)).toEqual({ label: '未知', translate: true, tone: 'secondary' });
  });

  it('成功、重试与失败采用不同语义', () => {
    expect(resolveEnumLabel('requestStatus', 'success')).toMatchObject({ label: '成功', tone: 'success' });
    expect(resolveEnumLabel('requestStatus', 'retried')).toMatchObject({ label: '重试', tone: 'warning' });
    expect(resolveEnumLabel('requestStatus', 'failed')).toMatchObject({ label: '失败', tone: 'destructive' });
  });

  it('级别表格与筛选复用标签和警告语义', () => {
    expect(enumOptions('eventLevel', ['info', 'warning', 'error'])).toEqual([
      { value: 'info', label: '信息', translate: true, tone: 'secondary' },
      { value: 'warning', label: '警告', translate: true, tone: 'warning' },
      { value: 'error', label: '错误', translate: true, tone: 'destructive' },
    ]);
    expect(resolveEnumLabel('eventType', 'site_notice').label).toBe('站点公告');
  });

  it('提供商优先使用现有元数据，缺少元数据时保留官方名称和未知 key', () => {
    expect(resolveProviderLabel('antigravity').label).toBe('Antigravity');
    expect(resolveProviderLabel('gemini-cli').label).toBe('Gemini CLI');
    expect(resolveProviderLabel('codex').label).toBe('Codex');
    expect(resolveProviderLabel('claude').label).toBe('Claude');
    expect(resolveProviderLabel('antigravity', [{ provider: 'antigravity', label: 'Provider display name' }])).toMatchObject({ label: 'Provider display name', translate: false });
    expect(resolveProviderLabel('自定义_provider')).toMatchObject({ label: '自定义_provider', translate: false });
    expect(resolveProviderLabel('constructor')).toMatchObject({ label: 'constructor', translate: false });
    expect(resolveProviderLabel(null)).toMatchObject({ label: '未知', translate: true });
  });
});
