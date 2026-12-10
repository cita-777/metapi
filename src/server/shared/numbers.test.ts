import { describe, expect, it } from 'vitest';
import {
  asFiniteNumber,
  coerceFiniteNumber,
  parseBatchIds,
  parseDistinctBatchIds,
  parseFiniteNumber,
  parseFloatPrefix,
  parseIntegerIdOrNull,
  parsePositiveInteger,
  roundNonNegativeInteger,
  truncateNonNegativeInteger,
} from './numbers.js';

describe('有限数字与正整数', () => {
  it('区分数值、完整数字字符串、数字前缀和 Number 强制转换', () => {
    expect(asFiniteNumber('12', null)).toBeNull();
    expect(parseFiniteNumber(' 12.5 ')).toBe(12.5);
    expect(parseFiniteNumber('12.5 seconds')).toBeUndefined();
    expect(parseFloatPrefix('12.5 seconds')).toBe(12.5);
    expect(coerceFiniteNumber('', -1)).toBe(0);
    expect(coerceFiniteNumber(Infinity, -1)).toBe(-1);
    expect(roundNonNegativeInteger('1.6')).toBe(2);
    expect(truncateNonNegativeInteger('1.6')).toBe(1);
  });

  it('正整数先截断再判断正数，非有限值和溢出返回空值', () => {
    expect(parsePositiveInteger(0.5)).toBeUndefined();
    expect(parsePositiveInteger(3.9)).toBe(3);
    expect(parsePositiveInteger(' 12more ')).toBe(12);
    expect(parsePositiveInteger('0')).toBeUndefined();
    expect(parseIntegerIdOrNull(1.5)).toBeNull();
    expect(parseIntegerIdOrNull('12more')).toBe(12);
    const overflow = '9'.repeat(310);
    expect(parsePositiveInteger(overflow)).toBeUndefined();
    expect(parseIntegerIdOrNull(overflow)).toBeNull();
  });

  it('批量 ID 的前缀解析、去重和上限由各入口决定', () => {
    const values = ['3x', 2, 2, -1, 4.7];
    expect(parseBatchIds(values)).toEqual([3, 2, 2, 4]);
    expect(parseDistinctBatchIds(values)).toEqual([2, 4]);
    expect(parseDistinctBatchIds(Array.from({ length: 510 }, (_, i) => i + 1))).toHaveLength(500);
  });
});
