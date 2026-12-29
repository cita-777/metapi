import { accountsRouter } from './accounts.js';
import { dataRouters } from './data.js';
import { modelsRouter } from './models.js';
import { oauthRouter } from './oauth.js';
import { routesRouter } from './routes.js';
import { sitesRouter } from './sites.js';
import { tasksRouter } from './tasks.js';
import { trpc } from './trpc.js';

export const appRouter = trpc.router({
  ...dataRouters,
  accounts: accountsRouter,
  models: modelsRouter,
  oauth: oauthRouter,
  routes: routesRouter,
  sites: sitesRouter,
  tasks: tasksRouter,
});
export type AppRouter = typeof appRouter;
