import { describe, expect, it } from 'vitest';
import { buildStartupEndpoints, buildStartupSummaryLines } from './startupInfo.js';

describe('startupInfo', () => {
  it('builds single-port endpoint summary for admin and proxy APIs', () => {
    const endpoints = buildStartupEndpoints({
      port: 4000,
      host: '0.0.0.0',
    });

    expect(endpoints.baseUrl).toBe('http://127.0.0.1:4000');
    expect(endpoints.adminDashboardUrl).toBe('http://127.0.0.1:4000');
    expect(endpoints.adminApiExample).toBe('http://127.0.0.1:4000/api/trpc/dashboard.summary');
    expect(endpoints.proxyApiExample).toBe('http://127.0.0.1:4000/v1/chat/completions');
  });

  it('启动示例使用可展开的环境变量，不输出令牌或其前后缀', () => {
    const config = {
      port: 4000,
      host: '0.0.0.0',
      authToken: 'a731-admin-eb47',
      proxyToken: 'c249-proxy-d362',
    };
    const lines = buildStartupSummaryLines(config);

    expect(lines.some((line) => line.includes('metapi running'))).toBe(true);
    expect(lines.some((line) => line.includes('Dashboard: http://127.0.0.1:4000'))).toBe(true);
    expect(lines.some((line) => line.includes('/api/trpc/dashboard.summary'))).toBe(true);
    expect(lines.some((line) => line.includes('/v1/chat/completions'))).toBe(true);
    const output = lines.join('\n');
    expect(output).not.toMatch(/a731|eb47|c249|d362/);
    expect(output).toContain('/api/trpc/dashboard.summary\' -H "Authorization: Bearer $AUTH_TOKEN"');
    expect(output).toContain('/v1/chat/completions\' -H "Authorization: Bearer $PROXY_TOKEN"');
    expect(output).toContain('"model":"<your-model>"');
  });
});
