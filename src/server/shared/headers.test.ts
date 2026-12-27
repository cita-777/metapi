import { describe, expect, it } from 'vitest';
import { extractBearerToken, getHeaderValue, getHeaderValues, getInputHeader, getRawStringHeader, getResponseHeader, withoutConnectionHeaders } from './headers.js';

describe('共享请求头读取', () => {
  it('Connection 即使没有有效值也会移除，不影响其他头', () => {
    for (const value of ['', '   ', [], [' ', null], undefined]) {
      expect(withoutConnectionHeaders({ Connection: value, keep: 'ok' })).toStrictEqual({ keep: 'ok' });
    }
    expect(withoutConnectionHeaders({ connection: '', Connection: ['Drop, Other'], drop: 'x', other: 'y' })).toEqual({});
  });

  it.each([
    ['Bearer abc', 'abc'],
    ['bEaReR\t abc ', 'abc'],
    ['Bearer', ''],
    ['Bearer ', ''],
    ['Bearerabc', 'Bearerabc'],
    ['', undefined],
    ['   ', undefined],
    ['\t', undefined],
    [undefined, undefined],
  ])('按方案名边界提取 Authorization：%s', (raw, expected) => {
    expect(extractBearerToken(raw)).toBe(expected);
  });

  it('保留大小写重复键、空字符串和空数组的查找顺序', () => {
    const headers = { ' X ': ' padded ', X: '', x: [' ', false, ' second ', 'third'] };
    expect(getHeaderValues(headers, 'x')).toEqual(['padded', 'second', 'third']);
    expect(getHeaderValue(headers, 'x', { trimNames: false })).toBe('second');
    expect(getHeaderValue({ X: '', x: 'later' }, 'x', { stopAtEmptyString: true })).toBeNull();
    expect(getResponseHeader(headers, 'x')).toBeUndefined();
    expect(getResponseHeader({ X: [], x: 'later' }, 'x')).toBe('later');
    expect(getInputHeader({ X: [], x: 'later' }, 'x')).toBeNull();
  });

  it('分别读取原始握手值和 Fetch Headers', () => {
    expect(getRawStringHeader({ ' X ': ' value ' }, 'x')).toBe(' value ');
    expect(getRawStringHeader({}, 'x')).toBe('');
    expect(getResponseHeader(new Headers({ X: ' value ' }), 'x')).toBe('value');
    expect(getResponseHeader(new Headers(), 'x')).toBeUndefined();
  });
});
