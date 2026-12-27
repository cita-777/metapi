import { describe, expect, it } from 'vitest';
import { balanceFailureMessage, classifyFailureReason, initialBalanceWarning } from './failureReasonService.js';

describe('failureReasonService', () => {
  it('余额和初始化提示仅保留完全匹配的资料核对文案', () => {
    const hint = '请核对账号状态和用户 ID';
    expect(balanceFailureMessage(hint)).toBe(hint);
    expect(initialBalanceWarning(new Error(hint))).toBe(`连接已保存，${hint}`);
    for (const message of [`${hint} private-body`, ` ${hint}`, `${hint}\n`]) {
      expect(balanceFailureMessage(new Error(message))).toBe('余额刷新失败（未知错误）');
      expect(initialBalanceWarning(message)).toBe('连接已保存，余额刷新失败（未知错误）');
    }
  });

  it.each(['PoW required', '需要工作量证明', '人工签到：需要 PoW 工作量证明'])('解释人工签到原因 %s', (message) => {
    expect(classifyFailureReason({ status: 'skipped', message })).toMatchObject({
      code: 'manual_pow_required', category: 'verification', detailHint: expect.stringContaining('PoW'),
    });
  });

  it('识别关闭签到的中英文记录', () => {
    for (const message of ['站点未开启签到', 'Check-in feature is not enabled']) {
      expect(classifyFailureReason({ message, status: 'skipped' }).code).toBe('checkin_not_supported');
    }
  });

  it('classifies turnstile requirement as manual verification', () => {
    const result = classifyFailureReason({
      message: 'Turnstile token 为空',
      status: 'failed',
    });
    expect(result.code).toBe('manual_turnstile_required');
    expect(result.category).toBe('verification');
  });

  it('classifies cloudflare tunnel outage', () => {
    const result = classifyFailureReason({
      message: 'HTTP 530 Cloudflare Tunnel error | Error 1033',
      status: 'failed',
      httpStatus: 530,
    });
    expect(result.code).toBe('cloudflare_tunnel_unavailable');
    expect(result.category).toBe('network');
  });

  it('classifies token errors using status and message', () => {
    const result = classifyFailureReason({
      message: 'invalid access token',
      status: 'failed',
      httpStatus: 401,
    });
    expect(result.code).toBe('token_expired');
    expect(result.category).toBe('auth');
  });

  it('classifies already checked in as state info', () => {
    const result = classifyFailureReason({
      message: '今天已经签到过啦',
      status: 'success',
    });
    expect(result.code).toBe('already_checked_in');
    expect(result.category).toBe('state');
  });

  it('classifies missing checkin endpoint as site capability issue', () => {
    const result = classifyFailureReason({
      message: 'checkin endpoint not found',
      status: 'skipped',
    });
    expect(result.code).toBe('checkin_not_supported');
    expect(result.category).toBe('site');
    expect(result.title).toBe('站点未开启签到');
  });

  it('classifies sub2api unsupported checkin message as site capability issue', () => {
    const result = classifyFailureReason({
      message: 'Check-in is not supported by Sub2API',
      status: 'failed',
    });
    expect(result.code).toBe('checkin_not_supported');
    expect(result.category).toBe('site');
  });

  it('classifies localized Chinese site/checkin/timeout messages consistently with legacy English records', () => {
    expect(classifyFailureReason({ message: '站点已禁用', status: 'skipped' }).code).toBe('site_disabled');
    expect(classifyFailureReason({ message: '站点不支持签到，未找到签到接口', status: 'skipped' }).code).toBe('checkin_not_supported');
    expect(classifyFailureReason({ message: 'Sub2API 不支持签到', status: 'failed' }).code).toBe('checkin_not_supported');
    expect(classifyFailureReason({ message: '令牌验证超时（12s）', status: 'failed' }).code).toBe('network_timeout');
  });

  it('签到成功时，消息里的天数、“超时”“不支持签到”不算失败原因', () => {
    for (const message of ['签到成功，已经签到 7 天，获得 0.5', '签到成功，超时未领取奖励将失效', '签到成功，本站不支持签到补签']) {
      expect(classifyFailureReason({ message, status: 'success' })).toMatchObject({ code: 'unknown_error', title: '执行成功' });
    }
    expect(classifyFailureReason({ message: '今日已签到', status: 'success' }).code).toBe('already_checked_in');
  });

  it('同时提到不支持签到和令牌过期时，按令牌失效归类', () => {
    expect(classifyFailureReason({ message: '不支持签到：令牌已过期', status: 'failed' }).code).toBe('token_expired');
    expect(classifyFailureReason({ message: 'Cloudflare challenge：不支持签到', status: 'failed' }).code).toBe('cloudflare_challenge');
    expect(classifyFailureReason({ message: 'error 1033：不支持签到', status: 'failed' }).code).toBe('cloudflare_tunnel_unavailable');
  });
});
