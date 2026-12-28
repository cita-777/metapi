import { describe, expect, it } from 'vitest';
import { backgroundErrorSummary, errorMessage, summarizeError, summarizeTaskError } from './errors.js';

describe('服务端错误文案', () => {
  it('保留通用字符串化和已有入口的 message 兜底', () => {
    expect(errorMessage('reason')).toBe('reason');
    expect(errorMessage(new Error(''))).toBe('');
    expect(errorMessage(new Error(''), '参数无效')).toBe('参数无效');
    expect(errorMessage({ message: 'driver' }, '参数无效')).toBe('driver');
    expect(errorMessage('reason', '参数无效')).toBe('参数无效');
  });

  it('更新摘要保留原始字符串，后台任务继续序列化对象', () => {
    expect(summarizeError(new Error(''), 'update failed')).toBe('Error');
    expect(summarizeError(0, 'update failed')).toBe('update failed');
    expect(summarizeError('  detail  ', 'update failed')).toBe('  detail  ');
    expect(summarizeTaskError('  detail  ')).toBe('detail');
    expect(summarizeTaskError({ status: 503 })).toBe('{"status":503}');
  });

  it('读取异常属性或转换字符串失败时总能返回安全摘要', () => {
    const unreadable = Object.defineProperties(new Error(), {
      message: { get() { throw new Error('message'); } },
      cause: { get() { throw new Error('cause'); } },
      name: { get() { throw new Error('name'); } },
      stack: { get() { throw new Error('stack'); } },
    });
    expect(errorMessage(unreadable, '失败')).toBe('失败');
    expect(errorMessage({ toString() { throw new Error('toString'); } })).toBe('未知错误');
    expect(summarizeError(unreadable, '失败')).toBe('失败');
    expect(summarizeTaskError(unreadable)).toBe('未知错误');
    expect(backgroundErrorSummary(unreadable)).toBe('Error');
    expect(backgroundErrorSummary({ get code() { throw new Error('code'); } })).toBe('Error');
    expect(backgroundErrorSummary(new Error('sql', { cause: { code: 'SQLITE_BUSY' } }))).toBe('SQLITE_BUSY');
  });
});
