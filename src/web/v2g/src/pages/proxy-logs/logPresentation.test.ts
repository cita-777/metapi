import { describe, expect, it } from 'vitest';
import type { InsightLog } from '../../../../api';
import { billingOf, cureOf, failureOf, latencyLevel, logLamp } from './logPresentation';

const log = (value: Partial<InsightLog>) => ({ status: 'failed', terminationReason: 'upstream_error', httpStatus: null, ...value }) as InsightLog;

describe('使用日志的结果说明', () => {
  it('客户端断开不算失败，换过通道是警告', () => {
    expect(logLamp(log({ terminationReason: 'client_abort' }))).toBe('off');
    expect(logLamp(log({ status: 'retried' }))).toBe('warn');
    expect(logLamp(log({}))).toBe('error');
    expect(logLamp(log({ status: 'success' }))).toBe('on');
    expect(failureOf(log({ status: 'success' }))).toBeNull();
  });

  it.each([
    [401, '上游拒绝调用'],
    [403, '上游拒绝调用'],
    [402, '额度用完或限流'],
    [429, '额度用完或限流'],
    [404, '上游没有这个模型'],
    [502, '上游出错'],
    [418, '调用失败'],
    [null, '调用失败'],
  ])('状态码 %s 写成“%s”', (httpStatus, short) => {
    expect(failureOf(log({ httpStatus }))?.short).toBe(short);
  });

  it('没有选到通道时不说成上游出错', () => {
    expect(failureOf(log({ httpStatus: 503, accountId: null, channelId: null }))?.short).toBe('没有可用的通道');
    expect(failureOf(log({ httpStatus: 503, accountId: 1, channelId: null }))?.short).toBe('上游出错');
  });

  it('修复入口依据通道和状态码选择，连接已移除时不再跳去编辑它', () => {
    for (const httpStatus of [401, 402, 403, 429]) {
      expect(cureOf(log({ accountId: 1, httpStatus }))).toBe('connection');
    }
    expect(cureOf(log({ accountId: null, channelId: 1, httpStatus: 401 }))).toBe('retry');
    expect(cureOf(log({ accountId: null, channelId: null, httpStatus: 503 }))).toBe('route');
    expect(cureOf(log({ accountId: 1, httpStatus: 404 }))).toBe('route');
    expect(cureOf(log({ accountId: 1, httpStatus: 503 }))).toBe('retry');
  });

  it('超时优先于状态码', () => {
    expect(failureOf(log({ terminationReason: 'timeout', httpStatus: 504 }))?.short).toBe('上游超时');
  });

  it('耗时换算后始终在 0 到 1 之间，越慢越高', () => {
    expect(latencyLevel(null)).toBe(0);
    expect(latencyLevel(50)).toBe(0);
    expect(latencyLevel(1_000)).toBeLessThan(latencyLevel(10_000));
    expect(latencyLevel(10_000_000)).toBe(1);
  });

  it('计费明细不完整时当作没有', () => {
    expect(billingOf(log({ billingDetails: null }))).toBeNull();
    expect(billingOf(log({ billingDetails: { usage: {} } }))).toBeNull();
    expect(billingOf(log({ billingDetails: { usage: {}, pricing: {}, breakdown: {} } }))).not.toBeNull();
  });
});
