import { mocked } from 'storybook/test';
import { withApiResponse } from '../../../apiTransport';
import type { Scenario } from '@/demo/fixtures/scenarios';

export function mockRequests(
  handlers: Record<string, (params: URLSearchParams, body: unknown) => unknown>,
  resource: string,
  scenario: Scenario,
  message: string,
) {
  mocked(withApiResponse).mockImplementation(async (url, { signal, method = 'GET', body }, consume) => {
    const { pathname, searchParams } = new URL(url, location.origin);
    if (pathname === resource) {
      if (scenario === 'Error') throw new Error(message);
      if (scenario === 'Loading') {
        return new Promise<never>((_, reject) => {
          signal?.addEventListener('abort', () => reject(signal.reason), { once: true });
        });
      }
    }
    const handler = handlers[pathname];
    if (!handler || (method !== 'GET' && ![
      '/api/trpc/routes.decisions', '/api/trpc/routes.preview', '/api/trpc/routes.matchModels',
      '/api/trpc/usage.page', '/api/trpc/usage.summary',
    ].includes(pathname))) {
      throw new Error(`未模拟的操作：${method} ${pathname}`);
    }
    const payload: unknown = typeof body === 'string' && body ? JSON.parse(body) : body;
    return consume(Response.json(handler(searchParams, payload)));
  });
}
