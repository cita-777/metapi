import { describe, expect, it } from 'vitest';
import {
  asNonEmptyString,
  asRecord,
  asRecordOrEmpty,
  asStringArray,
  asTrimmedString,
  cloneJsonValue,
  isNonNullObject,
  isRecord,
  safeJsonStringify,
} from './values.js';

describe('共享值解析', () => {
  it('区分数组、非空对象和缺失的 record', () => {
    const array = [1];
    expect(isNonNullObject(array)).toBe(true);
    expect(isRecord(array)).toBe(false);
    expect(isRecord(null)).toBe(false);
    expect(asRecord(array)).toBeNull();
    expect(asRecordOrEmpty(array)).toEqual({});
    const record = Object.create(null);
    expect(asRecord(record)).toBe(record);
  });

  it('保留字符串与数组解析器各自的空值', () => {
    expect(asTrimmedString(12)).toBe('');
    expect(asNonEmptyString('  ')).toBeUndefined();
    expect(asStringArray('a')).toBeUndefined();
    expect(asStringArray(['  ', 1, ' a ', 'a'])).toEqual(['a', 'a']);
  });

  it('逐属性深拷贝，保留 undefined 字段和稀疏数组空位', () => {
    const date = new Date('2025-01-02T03:04:05Z');
    const list = new Array<unknown>(3);
    list[1] = undefined;
    list[2] = { value: 1 };
    const source = { date, list, absent: undefined };
    const copy = cloneJsonValue(source);
    expect(copy).toStrictEqual({ ...source, date: {} });
    expect(copy.list).not.toBe(list);
    expect(copy.list[2]).not.toBe(list[2]);
    expect(0 in copy.list).toBe(false);
    expect(1 in copy.list).toBe(true);
  });

  it('原始值原样返回，序列化失败时返回空串', () => {
    expect(cloneJsonValue(1n)).toBe(1n);
    expect(safeJsonStringify(1n)).toBe('');
    expect(safeJsonStringify(undefined)).toBeUndefined();
  });
});
