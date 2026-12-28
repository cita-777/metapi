import { routesRouter } from './routes.js';
import { trpc } from './trpc.js';

export const appRouter = trpc.router({ routes: routesRouter });
export type AppRouter = typeof appRouter;
