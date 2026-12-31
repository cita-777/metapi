import { vi } from 'vitest';
import { z } from 'zod';

const mocks = vi.hoisted(() => ({ fetch: vi.fn() }));

vi.mock('undici', async (importOriginal) => ({
  ...await importOriginal<typeof import('undici')>(),
  fetch: mocks.fetch,
}));

export const fetchMock = mocks.fetch;

const jsonPost = z.tuple([z.string(), z.object({
  method: z.literal('POST'),
  headers: z.record(z.string(), z.string()),
  body: z.string(),
})]);
const jsonObject = z.record(z.string(), z.unknown());
export const jsonRecords = jsonObject.array();

/** 检查实际发出的 JSON POST。保留原始请求头大小写，让协议断言能发现差异。 */
export function postedJson(index = 0) {
  const [url, { headers, body }] = jsonPost.parse(fetchMock.mock.calls.at(index));
  return { url, headers, body: jsonObject.parse(JSON.parse(body)) };
}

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
