import { describe, expect, it } from 'vitest';
import { errorMessage, summarizeError, summarizeTaskError } from './errors.js';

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
});
