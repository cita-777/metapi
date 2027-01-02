import { clientPost } from '../../test-fixtures/clientPost.js';
import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { fetchMock, postedJson } from '../../test-fixtures/undiciMock.js';
import { insertProxyLog, tokenRouter } from '../../test-fixtures/proxyRouteMocks.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

describe('/v1/search route', () => {
  let app: FastifyInstance;
  const result = { object: 'search.result', data: [{ title: 'AxonHub' }] };
  const search = (fields: { max_results?: number; stream?: boolean } = {}) => app.inject(clientPost('search', '__search', {
    headers: { authorization: 'Bearer sk-demo' }, payload: { query: 'axonhub', ...fields },
  }));

  beforeAll(async () => {
    await migrateTestDb();
    const { searchProxyRoute } = await import('./search.js');
    app = await createRouteApp(searchProxyRoute);
  });

  beforeEach(() => {
    vi.resetAllMocks();
    tokenRouter.selectChannel.mockReturnValue({
      channel: { id: 11, routeId: 22 },
      site: { id: 44, name: 'demo-site', url: 'https://upstream.example.com', platform: 'openai' },
      account: { id: 33, username: 'demo-user' },
      tokenName: 'default',
      tokenValue: 'sk-demo',
      actualModel: '__search',
    });
    tokenRouter.selectNextChannel.mockReturnValue(null);
  });

  it('defaults model to __search and forwards to the upstream /v1/search endpoint', async () => {
    fetchMock.mockResolvedValue(Response.json(result));
    const response = await search();
    expect(response.statusCode).toBe(200);
    expect(tokenRouter.selectChannel).toHaveBeenCalledWith('__search', expect.anything());
    const { url, body } = postedJson();
    expect(url).toBe('https://upstream.example.com/v1/search');
    expect(body).toEqual({ query: 'axonhub', max_results: 10, model: '__search' });
    expect(insertProxyLog).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ status: 'success', modelRequested: '__search' }));
  });

  it('keeps returning a successful search response when channel success bookkeeping fails', async () => {
    fetchMock.mockResolvedValue(Response.json(result));
    tokenRouter.recordSuccess.mockRejectedValueOnce(new Error('record success failed'));
    const response = await search();
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual(result);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(tokenRouter.selectNextChannel).not.toHaveBeenCalled();
  });

  const rangeError = 'max_results must be an integer between 1 and 20';
  it.each([
    { name: 'rejects max_results outside the allowed range', fields: { max_results: 21 }, message: rangeError },
    { name: 'rejects max_results below the allowed range', fields: { max_results: 0 }, message: rangeError },
    { name: 'rejects streaming search requests', fields: { stream: true }, message: 'search does not support streaming' },
  ])('$name', async ({ fields, message }) => {
    const response = await search(fields);
    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ error: { message, type: 'invalid_request_error' } });
    expect(tokenRouter.selectChannel).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
