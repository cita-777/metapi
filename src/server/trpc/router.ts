import { modelsRouter } from './models.js';
import { routesRouter } from './routes.js';
import { tasksRouter } from './tasks.js';
import { trpc } from './trpc.js';

export const appRouter = trpc.router({ models: modelsRouter, routes: routesRouter, tasks: tasksRouter });
export type AppRouter = typeof appRouter;
