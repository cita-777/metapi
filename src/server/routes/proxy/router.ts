import { FastifyInstance } from 'fastify';
import { consumeDeferredProxyRequest, getProxyAuthContext, proxyAuthMiddleware } from '../../middleware/auth.js';
import { registerOriginalRequestCapture } from '../../proxy-core/originalRequestCapture.js';
import { registerLogicalRequestLifecycle } from '../../proxy-core/logicalRequestLifecycle.js';
import { getProxyJsonEncoding, registerProxyRequestDecompression } from '../../proxy-core/requestDecompression.js';
import { chatProxyRoute, claudeMessagesProxyRoute } from './chat.js';
import { modelsProxyRoute } from './models.js';
import { embeddingsProxyRoute } from './embeddings.js';
import { completionsProxyRoute } from './completions.js';
import { responsesProxyRoute } from './responses.js';
import { imagesProxyRoute } from './images.js';
import { searchProxyRoute } from './search.js';
import { geminiProxyRoute } from '../../proxy-core/surfaces/geminiSurface.js';
import { videosProxyRoute } from './videos.js';
import { filesProxyRoute } from '../../proxy-core/surfaces/filesSurface.js';
import { rerankProxyRoute } from './rerank.js';

export async function proxyRoutes(app: FastifyInstance) {
  registerLogicalRequestLifecycle(app, getProxyAuthContext);
  app.addHook('onRequest', async (request, reply) => {
    await proxyAuthMiddleware(request, reply, { deferRequestCount: !!getProxyJsonEncoding(request) });
  });
  registerProxyRequestDecompression(app, consumeDeferredProxyRequest);

  await app.register(async (conversations) => {
    registerOriginalRequestCapture(conversations);
    await conversations.register(chatProxyRoute);
    await conversations.register(claudeMessagesProxyRoute);
    await conversations.register(responsesProxyRoute);
    await conversations.register(geminiProxyRoute);
  });
  await app.register(completionsProxyRoute);
  await app.register(modelsProxyRoute);
  await app.register(embeddingsProxyRoute);
  await app.register(searchProxyRoute);
  await app.register(filesProxyRoute);
  await app.register(rerankProxyRoute);
  await app.register(imagesProxyRoute);
  await app.register(videosProxyRoute);
}
