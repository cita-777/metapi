// 余额接口与推理路径、备用端点无关。只使用已登记的 HTTPS 来源和固定路径。
const kimi = (origin, currency) => Object.freeze({ origin, path: '/v1/users/me/balance', currency });
export const OFFICIAL_BALANCE_PROVIDERS = Object.freeze({
  deepseek: Object.freeze({ origin: 'https://api.deepseek.com', path: '/user/balance', currency: 'multi' }),
  moonshot: kimi('https://api.moonshot.cn', 'CNY'),
  moonshotIntl: kimi('https://api.moonshot.ai', 'USD'),
});

export function resolveOfficialBalanceProvider(platform, baseUrl) {
  if (platform !== 'openai' && platform !== 'claude') return null;
  let url;
  try {
    url = new URL(baseUrl);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' || url.username || url.password) return null;
  return Object.values(OFFICIAL_BALANCE_PROVIDERS).find((provider) => provider.origin === url.origin) ?? null;
}

export const BALANCE_CNY_PER_USD = Object.freeze({ default: 7, min: 1, max: 100 });
