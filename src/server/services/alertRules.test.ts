import { describe, expect, it } from 'vitest';
import { appendSessionTokenRebindHint, isAlreadyCheckedInMessage, isManualVerificationRequiredMessage, isCloudflareChallenge, isTokenExpiredError, isUnsupportedCheckinMessage } from './alertRules.js';

describe('alertRules', () => {
  it.each([
    ['签到成功，已经签到 7 天，获得 0.5', false, false],
    ['已签到7天', false, false],
    ['已连续签到 7 天', false, false],
    ['累计签到过 7 天', false, false],
    ['已经签到过 7 天', false, false],
    ['already checked in 7 days', false, false],
    ['Already checked in for 7 days', false, false],
    ['Already signed in for 1 day', false, false],
    ['今日已签到，明天再来', true, false],
    ['今日已签到，已连续签到 7 天', true, false],
    ['已签到7天，今日已签到', true, false],
    ['Already checked in today, try again tomorrow', true, false],
    ['今天已经签到过啦', true, true],
    ['重复签到', true, true],
    ['Already checked in today', true, true],
  ] as const)('区分签到天数与重复签到（%s）', (message, legacy, confirmed) => {
    expect(isAlreadyCheckedInMessage(message)).toBe(legacy);
    expect(isAlreadyCheckedInMessage(message, 'confirmed')).toBe(confirmed);
  });

  it.each([
    ['PoW', true], ['complete pow first', true], ['工作量证明', true], ['请完成PoW验证', true],
    ['power', false], ['powered by', false], ['empower', false], ['Turnstile token is invalid', true],
  ] as const)('识别人工验证文案 %s', (message, expected) => {
    expect(isManualVerificationRequiredMessage(message)).toBe(expected);
  });

  it('detects cloudflare challenge messages', () => {
    expect(isCloudflareChallenge('Cloudflare challenge detected')).toBe(true);
    expect(isCloudflareChallenge('cf challenge required')).toBe(true);
    expect(isCloudflareChallenge('invalid token')).toBe(false);
  });

  it('detects token expiration by status or message', () => {
    expect(isTokenExpiredError({ status: 401, message: 'Unauthorized' })).toBe(true);
    expect(isTokenExpiredError({ status: 403, message: 'Forbidden' })).toBe(false);
    expect(isTokenExpiredError({ message: 'HTTP 401: access token required' })).toBe(true);
    expect(isTokenExpiredError({ message: 'jwt expired' })).toBe(true);
    expect(isTokenExpiredError({ message: 'token invalid' })).toBe(true);
    expect(isTokenExpiredError({ message: 'invalid access token' })).toBe(true);
    expect(isTokenExpiredError({ message: 'Token 无效' })).toBe(true);
    expect(isTokenExpiredError({ message: '无权进行此操作，未登录且未提供 access token' })).toBe(false);
    expect(isTokenExpiredError({ status: 500, message: 'upstream error' })).toBe(false);
  });

  it('does not treat endpoint dispatch denial as token expiration', () => {
    expect(isTokenExpiredError({
      status: 403,
      message: 'This group does not allow /v1/messages dispatch',
    })).toBe(false);
    expect(isTokenExpiredError({
      status: 403,
      message: 'dispatch denied for /v1/responses',
    })).toBe(false);
    expect(isTokenExpiredError({
      message: 'unauthorized',
    })).toBe(false);
  });

  it('已知回执状态时可忽略消息中的编号，仍识别明确的失效提示', () => {
    const response = { status: 503, inferStatusFromMessage: false };
    expect(isTokenExpiredError({ ...response, message: 'Service unavailable, request id: 401' })).toBe(false);
    expect(isTokenExpiredError({ ...response, message: 'access token expired' })).toBe(true);
    expect(isTokenExpiredError({ status: 503, message: 'upstream HTTP 401' })).toBe(true);
  });

  it.each([
    [400, "Error code: 400 - {'error': {'code': 'invalid_argument', 'message': 'input token limit is 202752', 'type': 'invalid_request_error'}}"],
    [401, 'Model minimax-m3-free is not supported for format openai'],
    [401, 'No payment method. Add a payment method here: https://example.com/billing'],
    [401, 'Model example is not supported'],
    [401, 'context_length_exceeded: maximum context length exceeded'],
    [400, 'invalid input token count'],
    [400, 'invalid token count'],
    [400, 'token budget is invalid'],
    [401, '无权进行此操作，未登录且未提供 access token'],
    [403, 'insufficient_quota'],
    [401, 'Unauthorized, not logged in and no access token provided'],
    [401, 'HTTP 401: 无权进行此操作，New-Api-User 与登录用户不匹配'],
    [401, '{"error":{"type":"authentication_error","message":"No payment method. Add a payment method."}}'],
    [401, '{"error":{"type":"authentication_error","message":"Model example is not supported for format openai"}}'],
  ])('keeps non-auth failure %s %s from expiring an account', (status, message) => {
    expect(isTokenExpiredError({ status, message })).toBe(false);
  });

  it.each([
    'invalid access token (invalid_request_error)',
    'API key is invalid. Visit https://example.com/billing',
    'refresh token has expired',
    '访问令牌已过期',
    '无效的令牌',
    '{"error":{"message":"Incorrect API key provided: fixture","type":"invalid_request_error","code":"invalid_api_key"}}',
    '{"error":{"message":"Authentication failed","type":"invalid_request_error","code":"invalid_token"}}',
    'Incorrect API key provided (invalid_request_error)',
    '{"error":{"type":"authentication_error","message":"Unable to authenticate"}}',
  ])('still recognizes explicit credential failure: %s', (message) => {
    expect(isTokenExpiredError({ status: 400, message })).toBe(true);
  });

  it('appends rebind hint for invalid access token messages', () => {
    expect(appendSessionTokenRebindHint('无权进行此操作，access token 无效'))
      .toContain('请在中转站重新生成系统访问令牌后重新绑定账号');
    expect(appendSessionTokenRebindHint('invalid access token'))
      .toContain('请在中转站重新生成系统访问令牌后重新绑定账号');
  });

  it('does not append rebind hint for unrelated messages', () => {
    expect(appendSessionTokenRebindHint('network timeout')).toBe('network timeout');
  });

  it('recognizes both Chinese and legacy English unsupported check-in messages', () => {
    expect(isUnsupportedCheckinMessage('站点不支持签到，未找到签到接口')).toBe(true);
    expect(isUnsupportedCheckinMessage('Sub2API 不支持签到')).toBe(true);
    expect(isUnsupportedCheckinMessage('checkin endpoint not found')).toBe(true);
    expect(isUnsupportedCheckinMessage('Check-in is not supported by Sub2API')).toBe(true);
  });
});
