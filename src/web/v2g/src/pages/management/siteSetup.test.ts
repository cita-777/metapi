import { describe, expect, it } from 'vitest';
import { ApiError } from '../../../../api';
import {
  addConnectionPath,
  completeSiteUrl,
  duplicateSiteId,
  explainSiteError,
  isDuplicateSite,
  isUndetectedPlatform,
  isValidSiteUrl,
  officialBrand,
  platformLabel,
  requiresOAuth,
  SITE_PLATFORMS,
  siteNameFromUrl,
} from './siteSetup';

const refused = (reason?: string) => new ApiError(400, 'Request rejected', { code: reason });

describe('站点地址', () => {
  it.each([
    [' relay.example.test ', 'https://relay.example.test'],
    ['http://relay.example.test', 'http://relay.example.test'],
    ['localhost:3000', 'http://localhost:3000'],
    ['127.0.0.1:3000', 'http://127.0.0.1:3000'],
    ['10.0.0.8', 'http://10.0.0.8'],
    ['192.168.1.8', 'http://192.168.1.8'],
    ['172.16.0.8', 'http://172.16.0.8'],
    ['172.31.0.8', 'http://172.31.0.8'],
    ['172.32.0.8', 'https://172.32.0.8'],
    ['new-api:3000', 'http://new-api:3000'],
    ['new_api/v1', 'http://new_api/v1'],
    ['', ''],
  ])('“%s”补全为“%s”', (text, url) => {
    expect(completeSiteUrl(text)).toBe(url);
  });

  it.each([
    ['https://www.relay.example.test/v1', 'relay.example.test'],
    ['relay.example.test', 'relay.example.test'],
    ['', ''],
    ['https://', ''],
  ])('“%s”的默认名称是“%s”', (url, name) => {
    expect(siteNameFromUrl(url)).toBe(name);
  });

  it.each([
    ['relay.example.test', true],
    ['http://127.0.0.1:4391/v1', true],
    ['https://user:pass@relay.example.test', false],
    ['https://relay.example.test/?token=private', false],
    ['localhost:3000', true],
    ['http://[::1]:3000', true],
    ['http://new-api:3000', true],
    ['http://new_api:3000/v1', true],
    ['new-api:3000', true],
    ['随便写的', false],
    ['http://-new-api', false],
    ['ftp://relay.example.test', false],
    ['http://', false],
    ['.example.test', false],
    ['example.', false],
    ['a..b', false],
  ])('本地校验地址“%s”为 %s', (text, valid) => {
    expect(isValidSiteUrl(text)).toBe(valid);
  });
});

it.each([
  [{ id: 3, platform: 'new-api', url: 'https://relay.example.test' }, false, '/sites?connect=3'],
  [{ id: 3, platform: 'codex', url: 'https://chatgpt.com/backend-api/codex' }, true, '/oauth?create=1&provider=codex'],
  [{ id: 3, platform: 'antigravity', url: 'https://cloudcode-pa.googleapis.com' }, true, '/oauth?create=1&provider=antigravity'],
  // 自建的 Codex 中转使用 API Key。
  [{ id: 3, platform: 'codex', url: 'https://relay.example.test' }, false, '/sites?connect=3'],
])('%o 只能授权：%s', (site, oauth, path) => {
  expect(requiresOAuth(site)).toBe(oauth);
  expect(addConnectionPath(site)).toBe(path);
});

it('没有指定站点时在表单里再选', () => {
  expect(addConnectionPath()).toBe('/sites?connect=any');
});

it('可选平台保留 OpenRouter，原 AnyRouter 站点使用 New API', () => {
  expect(SITE_PLATFORMS).toContain('openrouter');
  expect(platformLabel('openrouter')).toBe('OpenRouter');
  expect(SITE_PLATFORMS).toContain('new-api');
  expect(SITE_PLATFORMS).not.toContain('anyrouter');
});

it.each([
  ['api.minimax.cn', 'minimax'],
  ['api.minimaxi.com', 'minimax'],
  ['api.moonshot.cn', 'moonshot'],
  ['api.moonshot.ai', 'moonshot'],
])('仅为官方主机 %s 选择对应图标', (host, brand) => {
  expect(officialBrand('https://' + host + '/anthropic')).toBe(brand);
  expect(officialBrand('https://' + host + '.example.test')).toBeUndefined();
});

it('没有收录的平台和地址原样处理', () => {
  expect(platformLabel('new-api')).toBe('New API');
  expect(platformLabel('antigravity')).toBe('Antigravity');
  expect(platformLabel('toString')).toBe('toString');
  expect(officialBrand('https://api.anthropic.com/v1')).toBe('claude');
  expect(officialBrand('https://relay.example.test')).toBeUndefined();
  expect(officialBrand('不是地址')).toBeUndefined();
});

describe('站点保存失败的说明', () => {
  it.each([
    ['PLATFORM_UNDETECTED', '没有识别出平台类型'],
    ['DUPLICATE_SITE', '已经存在'],
  ])('%s', (reason, message) => {
    expect(() => explainSiteError(refused(reason))).toThrow(message);
    expect(isUndetectedPlatform(refused(reason))).toBe(reason === 'PLATFORM_UNDETECTED');
  });

  it('不认识的原因保留服务器的说明', () => {
    expect(() => explainSiteError(refused('SITE_CONFLICT'))).toThrow('Request rejected');
    expect(() => explainSiteError(new Error('连接中断'))).toThrow('连接中断');
    expect(isUndetectedPlatform(new Error('连接中断'))).toBe(false);
  });

  it('重复站点错误可以读出已有站点编号', () => {
    const dup = new ApiError(409, 'exists', { code: 'DUPLICATE_SITE', existingSiteId: 9 });
    expect(isDuplicateSite(dup)).toBe(true);
    expect(duplicateSiteId(dup)).toBe(9);
    expect(isDuplicateSite(refused('PLATFORM_UNDETECTED'))).toBe(false);
    expect(duplicateSiteId(refused('DUPLICATE_SITE'))).toBeUndefined();
  });
});
