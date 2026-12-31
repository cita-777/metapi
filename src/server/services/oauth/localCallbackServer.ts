import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { type AddressInfo } from 'node:net';
import { shutdownOauthSessions } from './sessionStore.js';
import { renderOauthCallbackPage } from './callbackPage.js';
import { getOAuthProviderDefinition, listOAuthProviderDefinitions } from './providers.js';
import {
  clearCallbackStates,
  getOAuthLoopbackCallbackServerState,
  recordCallbackState,
  resetCallbackState,
  type OAuthLoopbackCallbackServerState,
} from './callbackServerState.js';
import { handleOauthCallback, isOauthIdentityError } from './service.js';

type CallbackHandler = typeof handleOauthCallback;

type StartOAuthLoopbackCallbackServerOptions = {
  host?: string;
  port?: number;
  callbackHandler?: CallbackHandler;
};

const servers = new Map<string, Server>();
const startPromises = new Map<string, Promise<OAuthLoopbackCallbackServerState>>();

function respondHtml(request: IncomingMessage, response: ServerResponse, statusCode: number) {
  response.writeHead(statusCode, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  response.end(renderOauthCallbackPage(statusCode === 200, request.headers['accept-language']));
}

async function handleCallbackRequest(
  provider: string,
  request: IncomingMessage,
  response: ServerResponse,
  callbackHandler: CallbackHandler,
) {
  const definition = getOAuthProviderDefinition(provider);
  if (!definition) {
    response.writeHead(404);
    response.end('Not found');
    return;
  }

  if (request.method !== 'GET') {
    response.writeHead(405, { Allow: 'GET' });
    response.end('Method not allowed');
    return;
  }

  const requestUrl = URL.parse(request.url || '/', 'http://localhost');
  if (!requestUrl) {
    response.writeHead(400);
    response.end('Bad request');
    return;
  }
  if (requestUrl.pathname !== definition.loopback.path) {
    response.writeHead(404);
    response.end('Not found');
    return;
  }

  const params = requestUrl.searchParams;
  if (params.getAll('state').length > 1 || params.getAll('code').length + params.getAll('error').length > 1) {
    respondHtml(request, response, 400);
    return;
  }
  try {
    await callbackHandler({
      provider,
      state: requestUrl.searchParams.get('state') || '',
      code: requestUrl.searchParams.get('code') || undefined,
      error: requestUrl.searchParams.get('error') || undefined,
    });
    respondHtml(request, response, 200);
  } catch (error) {
    respondHtml(request, response, isOauthIdentityError(error) && error.statusCode === 409 ? 409 : 500);
  }
}

export async function startOAuthLoopbackCallbackServer(
  provider: string,
  options: StartOAuthLoopbackCallbackServerOptions = {},
): Promise<OAuthLoopbackCallbackServerState> {
  const definition = getOAuthProviderDefinition(provider);
  if (!definition) {
    throw new Error(`不支持的 OAuth 提供方：${provider}`);
  }
  if (servers.has(provider)) {
    return getOAuthLoopbackCallbackServerState(provider);
  }
  const existingStart = startPromises.get(provider);
  if (existingStart) {
    return existingStart;
  }

  const callbackHandler = options.callbackHandler || handleOauthCallback;
  const host = options.host || definition.loopback.host;
  const port = options.port ?? definition.loopback.port;
  const { path, redirectUri } = definition.loopback;
  const startPromise = new Promise<OAuthLoopbackCallbackServerState>((resolve, reject) => {
    const server = createServer((request, response) => {
      void handleCallbackRequest(provider, request, response, callbackHandler);
    });

    const finalizeFailure = (error: Error) => {
      recordCallbackState({
        provider,
        attempted: true,
        ready: false,
        host,
        port,
        path,
        redirectUri,
        error: error.message || `启动 ${provider} OAuth 回调监听服务失败`,
      });
      servers.delete(provider);
      reject(error);
    };

    const onStartupError = (error: Error) => {
      finalizeFailure(error);
    };

    server.once('error', onStartupError);
    server.listen(port, host, () => {
      server.off('error', onStartupError);
      servers.set(provider, server);
      const address = server.address() as AddressInfo | null;
      const listeningPort = address?.port || port;
      const listeningHost = address?.address || host;
      recordCallbackState({
        provider,
        attempted: true,
        ready: true,
        host: listeningHost,
        port: listeningPort,
        path,
        redirectUri,
      });
      resolve(getOAuthLoopbackCallbackServerState(provider));
    });
  }).finally(() => {
    startPromises.delete(provider);
  });

  startPromises.set(provider, startPromise);
  return startPromise;
}

export async function startOAuthLoopbackCallbackServers(
  options: StartOAuthLoopbackCallbackServerOptions = {},
): Promise<OAuthLoopbackCallbackServerState[]> {
  const results = await Promise.allSettled(
    listOAuthProviderDefinitions().map((provider) =>
      startOAuthLoopbackCallbackServer(provider.metadata.provider, options)),
  );
  return results.map((result, index) => {
    if (result.status === 'fulfilled') return result.value;
    return getOAuthLoopbackCallbackServerState(listOAuthProviderDefinitions()[index]!.metadata.provider);
  });
}

export async function stopOAuthLoopbackCallbackServers(): Promise<void> {
  shutdownOauthSessions();
  const activeServers = Array.from(servers.entries());
  servers.clear();
  clearCallbackStates();
  startPromises.clear();

  await Promise.all(activeServers.map(async ([provider, server]) => {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    }).catch((error) => {
      console.warn(`[oauth] 关闭 ${provider} 本地回调服务器失败`, error);
    });
    resetCallbackState(provider);
  }));
}
