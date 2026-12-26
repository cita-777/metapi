import { vi } from 'vitest';

const mocks = vi.hoisted(() => ({ fetch: vi.fn() }));

vi.mock('undici', async (importOriginal) => ({
  ...await importOriginal<typeof import('undici')>(),
  fetch: mocks.fetch,
}));

export const fetchMock = mocks.fetch;

/** 等到指定请求真正发出，再由测试决定返回时机。 */
export function deferNextFetch() {
  let respond: (value: Response) => void;
  const pending = new Promise<Response>((resolve) => { respond = resolve; });
  const started = new Promise<void>((resolve) => {
    fetchMock.mockImplementationOnce(() => {
      resolve();
      return pending;
    });
  });
  return { started, respond: (value: Response) => respond(value) };
}
