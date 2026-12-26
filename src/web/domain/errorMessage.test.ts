import { describe, expect, it } from 'vitest';
import {
  NETWORK_ERROR_MESSAGE,
  ZOD_INPUT_ERROR_MESSAGE,
  formatErrorDisplay,
  formatErrorText,
  formatRecordMessage,
  httpStatusErrorMessage,
} from './errorMessage.js';
import { translateText } from '../v2g/src/i18n';

describe('errorMessage localization (zh)', () => {
  it.each([
    ['Failed to fetch', NETWORK_ERROR_MESSAGE],
    ['NetworkError when attempting to fetch resource.', NETWORK_ERROR_MESSAGE],
    ['Load failed', NETWORK_ERROR_MESSAGE],
    ['fetch failed', '网络连接失败，请检查目标地址、网络或代理设置'],
    ['TypeError: fetch failed', '网络连接失败，请检查目标地址、网络或代理设置'],
    ['connect ECONNREFUSED 127.0.0.1:3000', '连接被拒绝（ECONNREFUSED），请检查目标服务是否运行或代理设置'],
    ['read ECONNRESET', '连接被对方中断（ECONNRESET），请稍后重试或检查代理设置'],
    ['getaddrinfo ENOTFOUND api.example.test', '无法解析域名（ENOTFOUND），请检查地址拼写或 DNS 设置'],
    ['getaddrinfo EAI_AGAIN api.example.test', 'DNS 解析暂时失败（EAI_AGAIN），请检查网络后重试'],
    ['connect ETIMEDOUT 10.0.0.1:443', '连接超时（ETIMEDOUT），请检查网络或代理设置'],
    ['connect ETIMEDOUT after 15000ms', '连接超时（ETIMEDOUT，15s），请检查网络或代理设置'],
    ['Request timed out after 30s', '请求超时（30s），请稍后重试或检查网络'],
    ['timeout of 5000ms exceeded', '请求超时（5s），请稍后重试或检查网络'],
    ['UND_ERR_CONNECT_TIMEOUT', '请求超时，请稍后重试或检查网络'],
    ['socket hang up', '连接意外中断，请稍后重试或检查代理设置'],
    ['This operation was aborted', '请求已取消'],
    ['Request cancelled', '请求已取消'],
    ['certificate has expired (CERT_HAS_EXPIRED)', '站点 SSL 证书已过期，无法建立安全连接'],
    ['DEPTH_ZERO_SELF_SIGNED_CERT', '站点使用了不受信任的自签名证书'],
    ['ERR_TLS_CERT_ALTNAME_INVALID', '站点 SSL 证书与域名不匹配'],
    ['unable to verify the first certificate', '站点 SSL 证书验证失败，请检查地址或 HTTPS 配置'],
    ['Invalid API key provided', 'API Key 无效或已失效，请检查凭据'],
    ['Invalid access token', '凭据无效或已过期，请更新凭据或重新登录'],
    ['Unauthorized', '身份验证未通过，请检查凭据'],
    ['Forbidden', '没有访问权限，请检查账号或凭据权限'],
    ['Access denied for this resource', '没有访问权限，请检查账号或凭据权限'],
    ['Insufficient quota', '账户余额或额度不足，请检查站点余额'],
    ['Your credit balance is too low', '账户余额或额度不足，请检查站点余额'],
    ['Rate limit exceeded', '请求过于频繁，触发限流，请稍后重试'],
    ['Too many requests', '请求过于频繁，触发限流，请稍后重试'],
    ['Model not found', '上游不支持或未找到请求的模型'],
    ['The model `gpt-4o-mini` does not exist', '上游不支持或未找到模型 gpt-4o-mini'],
    ['Endpoint not found', '请求的接口或资源不存在，请检查站点地址'],
    ['Not Found', '请求的接口或资源不存在，请检查站点地址'],
    ['Bad Gateway', '上游网关错误（HTTP 502），请稍后重试'],
    ['Service Unavailable', '上游服务暂时不可用，请稍后重试'],
    ['Internal Server Error', '上游服务器内部错误，请稍后重试'],
    ['Unexpected token < in JSON at position 0', '返回内容不是有效的 JSON，请检查站点地址或接口是否正常'],
    ['Unexpected end of JSON input', '返回内容不是有效的 JSON，请检查站点地址或接口是否正常'],
    ['JSON.parse: unexpected character at line 1', '返回内容不是有效的 JSON，请检查站点地址或接口是否正常'],
    ['HTTP 403', '没有访问权限（HTTP 403）'],
    ['Request failed with status code 502', '服务暂时不可用（HTTP 502），请稍后重试'],
  ])('translates known English error: %s', (raw, expected) => {
    expect(formatErrorDisplay(raw, { language: 'zh' })).toEqual({
      text: expected,
      detail: null,
    });
  });

  it('localizes ZodError instances and raw Zod issue JSON', () => {
    const zodError = new Error('[{"code":"invalid_type","expected":"string","path":["name"]}]');
    zodError.name = 'ZodError';
    expect(formatErrorDisplay(zodError, { language: 'zh' })).toEqual({
      text: ZOD_INPUT_ERROR_MESSAGE,
      detail: null,
    });
    expect(
      formatErrorDisplay('[{"code":"invalid_type","expected":"string","path":["url"]}]', {
        language: 'zh',
      }),
    ).toEqual({
      text: ZOD_INPUT_ERROR_MESSAGE,
      detail: null,
    });
  });

  it('replaces only the English clause in mixed Chinese+English messages', () => {
    expect(formatErrorDisplay('验证失败：fetch failed', { language: 'zh' })).toEqual({
      text: '验证失败：网络连接失败，请检查目标地址、网络或代理设置',
      detail: null,
    });
    expect(formatErrorDisplay('上游返回 HTTP 502：Bad Gateway', { language: 'zh' })).toEqual({
      text: '上游返回 HTTP 502：上游网关错误，请稍后重试',
      detail: null,
    });
    expect(
      formatErrorDisplay('部分操作未完成：#1: fetch failed；#2: Invalid API key', {
        language: 'zh',
      }),
    ).toEqual({
      text: '部分操作未完成：#1: 网络连接失败，请检查目标地址、网络或代理设置；#2: API Key 无效或已失效，请检查凭据',
      detail: null,
    });
    expect(
      formatErrorDisplay('模型获取失败（HTTP 403: forbidden）', { language: 'zh' }),
    ).toEqual({
      text: '模型获取失败（HTTP 403：没有访问权限，请检查账号或凭据权限）',
      detail: null,
    });
  });

  it('preserves URLs, ports, regex prefixes, and normal Chinese hints untouched', () => {
    expect(formatErrorText('文件地址要以 http:// 或 https:// 开头', { language: 'zh' })).toBe(
      '文件地址要以 http:// 或 https:// 开头',
    );
    expect(formatErrorText('代理 http://127.0.0.1:7890 无法访问', { language: 'zh' })).toBe(
      '代理 http://127.0.0.1:7890 无法访问',
    );
    expect(formatErrorText('模型 anthropic:claude-3-5 不可用', { language: 'zh' })).toBe(
      '模型 anthropic:claude-3-5 不可用',
    );
  });

  it('marks unrecognized English errors with optional HTTP status and retains raw detail', () => {
    expect(
      formatErrorDisplay('provider rejected authorization', { language: 'zh' }),
    ).toEqual({
      text: '站点返回了无法识别的错误',
      detail: 'provider rejected authorization',
    });

    const apiLike = Object.assign(new Error('upstream circuit breaker tripped'), { status: 502 });
    expect(formatErrorDisplay(apiLike, { language: 'zh' })).toEqual({
      text: '站点返回了无法识别的错误（HTTP 502）',
      detail: 'upstream circuit breaker tripped',
    });

    expect(
      formatErrorDisplay('Upstream returned HTTP 418: teapot rejected payload', {
        language: 'zh',
      }),
    ).toEqual({
      text: '站点返回了无法识别的错误（HTTP 418）',
      detail: 'Upstream returned HTTP 418: teapot rejected payload',
    });

    expect(
      formatErrorDisplay('没有发送成功：chat not found', { language: 'zh' }),
    ).toEqual({
      text: '没有发送成功：站点返回了无法识别的错误',
      detail: '没有发送成功：chat not found',
    });
  });

  it('does not misclassify identifiers, model names, URLs, error codes, or proper nouns', () => {
    const keepVerbatim = [
      'gpt-4o',
      'deepseek-ai/DeepSeek-V3',
      'https://api.example.test/v1',
      'ERR_CUSTOM_42',
      'invalid_request_error',
      'boom',
      'reset',
      'API Key',
      'New API',
      'OpenAI Chat',
    ];
    for (const token of keepVerbatim) {
      expect(formatErrorDisplay(token, { language: 'zh' })).toEqual({
        text: token,
        detail: null,
      });
    }
  });

  it('maps common HTTP status codes via httpStatusErrorMessage', () => {
    expect(httpStatusErrorMessage(502)).toBe('服务暂时不可用（HTTP 502），请稍后重试');
    expect(httpStatusErrorMessage(504)).toBe('网关响应超时（HTTP 504），请稍后重试');
    expect(httpStatusErrorMessage(403)).toBe('没有访问权限（HTTP 403）');
    expect(httpStatusErrorMessage(418)).toBe('请求失败（HTTP 418）');
  });
});

describe('errorMessage localization (en)', () => {
  const translateEn = (text: string) => translateText(text, 'en');

  it.each([
    ['目标 API Key 模型获取失败，身份未变更', 'Could not fetch models with the target API key. Identity unchanged'],
    ['目标账户令牌列表获取失败，原令牌保持不变', 'Could not fetch tokens for the target account. Original token unchanged'],
  ])('英文界面翻译身份验证错误 %s', (message, expected) => {
    expect(formatErrorDisplay(message, { language: 'en', translate: translateEn })).toEqual({ text: expected, detail: null });
  });

  it('keeps original English errors verbatim and never sets expandable detail', () => {
    expect(
      formatErrorDisplay('provider rejected authorization', {
        language: 'en',
        translate: translateEn,
      }),
    ).toEqual({
      text: 'provider rejected authorization',
      detail: null,
    });
    expect(
      formatErrorDisplay('Failed to fetch', {
        language: 'en',
        translate: translateEn,
      }),
    ).toEqual({
      text: 'Failed to fetch',
      detail: null,
    });
  });

  it('translates Chinese transport and status errors into English via translateText', () => {
    expect(
      formatErrorDisplay(NETWORK_ERROR_MESSAGE, {
        language: 'en',
        translate: translateEn,
      }),
    ).toEqual({
      text: 'Could not connect to Metapi. Check your network or make sure the service is running',
      detail: null,
    });
    expect(
      formatErrorDisplay(httpStatusErrorMessage(502), {
        language: 'en',
        translate: translateEn,
      }),
    ).toEqual({
      text: 'Service temporarily unavailable (HTTP 502). Try again later',
      detail: null,
    });
  });
});

describe('保留有用的原文', () => {
  const zh = (text: string) => formatErrorDisplay(text, { language: 'zh' });

  it('认得的长句保留原文，里面可能有模型名或额度', () => {
    const raw = 'Upstream returned HTTP 403: This token has no access to model demo-large, request forbidden';
    expect(zh(raw)).toEqual({ text: '上游返回 HTTP 403：没有访问权限，请检查账号或凭据权限', detail: raw });
  });

  it('认得的短句不需要原文', () => {
    expect(zh('fetch failed').detail).toBeNull();
    expect(zh('上游返回 HTTP 502：Bad Gateway').detail).toBeNull();
  });
});

describe('程序日志', () => {
  const zh = (text: string) => formatErrorDisplay(text, { language: 'zh' });
  const unauthorized = '身份验证未通过，请检查凭据';

  it.each([
    ['ID:2 @ 演示站点: HTTP 401: Unauthorized', `ID:2 @ 演示站点: HTTP 401：${unauthorized}`],
    ['demo-user @ Demo Relay: HTTP 401: Unauthorized', `demo-user @ Demo Relay: HTTP 401：${unauthorized}`],
    [
      'demo-user @ 演示站点 的 Token 无效或已过期 (HTTP 401: Unauthorized，请重新绑定账号)',
      `demo-user @ 演示站点 的 Token 无效或已过期 (HTTP 401：${unauthorized}，请重新绑定账号)`,
    ],
    ['访问令牌失效：HTTP 401: Unauthorized，请重新绑定账号', `访问令牌失效：HTTP 401：${unauthorized}，请重新绑定账号`],
    ['模型=demo-model, 原因=fetch failed', '模型=demo-model, 原因=网络连接失败，请检查目标地址、网络或代理设置'],
    ['demo-user @ 演示站点 (US): fetch failed', 'demo-user @ 演示站点 (US): 网络连接失败，请检查目标地址、网络或代理设置'],
    ['demo-user @ 演示站点: 今天已经签到过啦', 'demo-user @ 演示站点: 今天已经签到过啦'],
    ['demo-user @ 演示站点 的余额不足 (剩余 1，低于阈值 2)', 'demo-user @ 演示站点 的余额不足 (剩余 1，低于阈值 2)'],
  ])('%s', (raw, expected) => {
    expect(zh(raw).text).toBe(expected);
  });

  it.each([
    ['demo-user @ 演示站点: 站点开启了 Turnstile 校验，需要人工签到', 'demo-user @ 演示站点: Site has Turnstile verification enabled; manual check-in required'],
    ['demo-user @ 演示站点: HTTP 401: Unauthorized', 'demo-user @ 演示站点: HTTP 401: Unauthorized'],
    ['demo-user @ Demo Relay 的 Token 无效或已过期', 'Token for demo-user @ Demo Relay is invalid or expired'],
    ['模型=demo-model, 原因=fetch failed', 'Model=demo-model, reason=fetch failed'],
  ])('英文界面：%s', (raw, expected) => {
    expect(formatErrorDisplay(raw, { language: 'en', translate: (text) => translateText(text, 'en') }).text).toBe(expected);
  });

  it('不认识的原因保留账号和站点，并能查看原文', () => {
    const raw = 'ID:2 @ 演示站点: HTTP 401: Quota pool is rebalancing for demo tenants';
    expect(zh(raw)).toEqual({ text: 'ID:2 @ 演示站点: 站点返回了无法识别的错误（HTTP 401）', detail: raw });
    const expired = 'ID:2 @ 演示站点 的 Token 无效或已过期 (HTTP 401: Quota pool is rebalancing，请重新绑定账号)';
    expect(zh(expired)).toEqual({
      text: 'ID:2 @ 演示站点 的 Token 无效或已过期 (站点返回了无法识别的错误（HTTP 401），请重新绑定账号)',
      detail: expired,
    });
  });
});

describe('代理外壳里的中文原因', () => {
  it.each([
    ['[upstream:/v1/chat/completions] Upstream returned HTTP 503: 当前分组上游负载已饱和', '上游返回 HTTP 503：当前分组上游负载已饱和'],
    ['Upstream returned HTTP 503: 当前分组上游负载已饱和', '上游返回 HTTP 503：当前分组上游负载已饱和'],
    ['[upstream:/v1/messages] Upstream request failed: 站点维护中。请稍后再试', '请求上游失败：站点维护中。请稍后再试'],
    ['[upstream:/v1/messages] 额度不足', '额度不足'],
  ])('%s', (raw, text) => {
    expect(formatErrorDisplay(raw, { language: 'zh' })).toEqual({ text, detail: null });
  });
});

it('成功记录的英文说明不当成报错，失败记录照常转换', () => {
  expect(formatRecordMessage('Check-in successful', { language: 'zh', failed: false })).toBe('Check-in successful');
  expect(formatRecordMessage('fetch failed', { language: 'zh', failed: true })).toBe('网络连接失败，请检查目标地址、网络或代理设置');
  expect(formatRecordMessage('签到成功', { language: 'en', translate: (text) => translateText(text, 'en'), failed: false })).toBe(translateText('签到成功', 'en'));
});
