import { z } from 'zod';
import { routeDefaultsSchema } from '../../shared/routeDefaults.js';
import { trpc } from './trpc.js';

export const routesRouter = trpc.router({
  defaults: trpc.procedure
    .input(z.void())
    .output(routeDefaultsSchema)
    .query(({ ctx }) => ctx.readRouteDefaults()),
});
