import { describe, expect, it } from 'vitest';
import { translateText } from './i18n.js';

describe('translateText', () => {
  it.each([
    ['站点已禁用未刷新余额', /site.*disabled.*balance.*not refreshed/i],
    ['连接或站点设置已变更，请重新刷新', /connection or site settings changed.*refresh again/i],
    ['当前连接不支持查询余额', /connection does not support balance/i],
  ] as const)('跳过余额刷新时保留原因 %s', (source, hint) => {
    expect(translateText(source, 'en')).toMatch(hint);
  });

  it('连接初始化提示保留余额失败原因和连接编号', () => {
    expect(translateText('连接已保存，余额未刷新。连接或站点设置已变更，请重新刷新', 'en'))
      .toMatch(/connection saved.*balance.*connection or site settings changed.*refresh again/i);
    expect(translateText('连接已保存，余额刷新失败（HTTP 401），请检查余额查询权限', 'en'))
      .toMatch(/connection saved.*balance refresh failed.*HTTP 401.*permission/i);
    expect(translateText('连接已保存，请核对账号状态和用户 ID', 'en'))
      .toMatch(/connection saved.*check your account status and user ID/i);
    expect(translateText('初始化连接 #42 部分完成', 'en')).toMatch(/connection #42.*partially completed/i);
  });

  it.each([
    ['模型 Key 已保存，但路由重建失败。请刷新模型，不要重新创建 Key', /model key saved.*refresh models.*do not create/i],
    ['OpenRouter 已创建模型 Key「metapi」，连接身份随后已变化，请先核对', /model key "metapi".*connection changed.*check OpenRouter/i],
    ['OpenRouter 已创建模型 Key「team-3」，连接身份随后已变化，请先核对', /model key "team-3".*connection changed.*check OpenRouter/i],
    ['新建 OpenRouter 模型 Key 需要 UUID 格式的 creationId，重试时请沿用同一个值', /UUID.*creationId.*same value/i],
    ['自动创建模型 Key 不支持 modelAllowlist，请先创建，再到令牌页设置模型范围', /modelAllowlist.*Tokens page/i],
    ['自动创建模型 Key 不支持字段 isDefault，请到令牌页新建或粘贴', /isDefault.*Tokens page/i],
  ] as const)('OpenRouter 创建提示保留参数和后续操作 %s', (source, hint) => {
    expect(translateText(source, 'zh')).toBe(source);
    expect(translateText(source, 'en')).toMatch(hint);
  });

  it.each([
    ['写入基础设置失败，请核实重置结果', /save.*settings.*check.*reset/i],
    ['目标库已重置，调度未完全生效，请重启服务', /target database was reset.*restart the service/i],
    ['目标库已重置，请核实原库清理结果', /target database was reset.*check.*original database/i],
    ['目标库已重置，调度未完全生效，请重启服务。请核实原库清理结果', /target database was reset.*restart the service.*check.*original database/i],
  ] as const)('恢复出厂设置的提示保留处理结果和后续操作 %s', (source, hint) => {
    expect(translateText(source, 'zh')).toBe(source);
    expect(translateText(source, 'en')).toMatch(hint);
  });

  it('旧版 OpenRouter 列表区分未设置到期时间和已经过期的 Key', () => {
    expect(translateText('永不过期', 'en')).toBe('Never expires');
    expect(translateText('已过期', 'en')).toBe('Expired');
  });

  it.each([
    ['人工签到：需要 PoW 工作量证明', 'PoW'],
    ['站点开启了 Turnstile 校验，需要人工签到', 'Turnstile'],
    ['签到服务异常（HTTP 503）', 'HTTP 503'],
    ['签到成功，奖励未知', 'Reward unknown'],
    ['未确认签到成功', 'could not be confirmed'],
  ])('签到提示保留具体原因 %s', (source, reason) => {
    expect(translateText(source, 'zh')).toBe(source);
    expect(translateText(source, 'en')).toContain(reason);
    expect(translateText(source, 'en')).not.toMatch(/[\u3400-\u9fff]/);
  });

  it('keeps zh text unchanged in zh mode', () => {
    expect(translateText('模型广场', 'zh')).toBe('模型广场');
  });

  it('translates exact key in en mode', () => {
    expect(translateText('模型广场', 'en')).toBe('Model Marketplace');
  });

  it('supports phrase replacement for mixed text', () => {
    expect(translateText('覆盖槽位 3', 'en')).toBe('Coverage Slots 3');
    expect(translateText('共 12 个模型', 'en')).toBe('Total 12 models');
  });

  it('never returns Chinese characters in strict en mode', () => {
    const samples = [
      '站点已禁用',
      '缓存清理后重建失败：unknown error',
      '签到任务执行中，请稍后查看签到日志',
    ];

    for (const sample of samples) {
      expect(translateText(sample, 'en')).not.toMatch(/[\u3400-\u9fff]/);
    }
  });

  it('uses concrete english translations instead of fallback for common runtime text', () => {
    expect(translateText('切换到中文', 'en')).toBe('Switch to Chinese');
    expect(translateText('中', 'en')).toBe('ZH');
    expect(translateText('已处理（流式转换）', 'en')).toBe('Processed for streaming conversion');

    const samples = [
      '站点已禁用',
      '签到任务执行中，请稍后查看签到日志',
      '下游访问令牌至少 6 位（含 sk-）',
      '路由重建任务执行中，请稍后查看程序日志',
    ];

    for (const sample of samples) {
      const translated = translateText(sample, 'en');
      expect(translated).not.toBe('Untranslated');
      expect(translated).not.toMatch(/[\u3400-\u9fff]/);
    }
  });

  it('请求层和服务端的常见提示有整句英文', () => {
    expect(translateText('连不上 Metapi，请检查网络或确认服务正在运行', 'en')).toBe('Could not connect to Metapi. Check your network or make sure the service is running');
    expect(translateText('服务暂时不可用（HTTP 502），请稍后重试', 'en')).toBe('Service temporarily unavailable (HTTP 502). Try again later');
    expect(translateText('登录已失效，请重新登录', 'en')).toBe('Your session has expired. Sign in again.');
    expect(translateText('请求已取消', 'en')).toBe('Request cancelled');
    expect(translateText('上游未返回任何 API 令牌', 'en')).toBe('Upstream returned no API tokens');
    expect(translateText('没有找到这条使用日志，请刷新页面', 'en')).toBe('Usage log not found. Refresh the page');
    expect(translateText('该站点开启了反爬验证，无法使用账号密码登录，请在目标站点创建 API Key 后导入', 'en')).toMatch(/API key/i);
  });
});
