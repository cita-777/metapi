import { TRPCError } from '@trpc/server';
import type { RouteHandlers } from './routes.js';
import { withConversationProtocol } from '../proxy-core/channelSelection.js';
import { EMPTY_DOWNSTREAM_ROUTING_POLICY } from '../services/downstreamPolicyTypes.js';
import { createRouteChannels, deleteRouteChannel, updateRouteChannels } from '../services/routeChannelWriteService.js';
import { clearRouteCooldown } from '../services/routeCooldownService.js';
import { copyTokenRoute } from '../services/routeCopyService.js';
import { modelDecisions, queueRouteDecisionRefresh, routeDecisions, scopedDecisions } from '../services/routeDecisionRefreshService.js';
import { managedRoutes, matchRouteModels, routeChannels, routeChoices, routeSummaries } from '../services/routeManagementService.js';
import { queueModelRefreshAndRouteRebuild, rebuildRoutesOnly } from '../services/routeRefreshWorkflow.js';
import {
  createRoute, deleteRoute, retryRouteChannelSync, RouteCreationError, setRoutesEnabled, updateRoute,
} from '../services/routeWriteService.js';
import { InvalidRoutePreview, tokenRouter } from '../services/tokenRouter.js';

export const routeHandlers: RouteHandlers = {
  list: managedRoutes,
  summary: routeSummaries,
  choices: routeChoices,
  async channels(id) {
    const channels = await routeChannels(id);
    if (!channels) throw new TRPCError({ code: 'NOT_FOUND' });
    return channels;
  },
  matchModels: matchRouteModels,
  async preview({ protocol, ...draft }) {
    const policy = protocol && withConversationProtocol(EMPTY_DOWNSTREAM_ROUTING_POLICY, protocol);
    try {
      return await tokenRouter.previewRouteDraft(draft, policy);
    } catch (error) {
      if (!(error instanceof InvalidRoutePreview)) throw error;
      throw new TRPCError({ code: error.message === '路由不存在' ? 'NOT_FOUND' : 'BAD_REQUEST' });
    }
  },
  modelDecisions,
  scopedDecisions,
  decisions: routeDecisions,
  refreshDecisions: queueRouteDecisionRefresh,
  rebuild: () => rebuildRoutesOnly({ rebuildPatternRoutes: true }),
  refreshAndRebuild() {
    const { task, reused } = queueModelRefreshAndRouteRebuild({ rebuildPatternRoutes: true });
    return { taskId: task.id, reused };
  },
  async clearCooldown(id) {
    const result = await clearRouteCooldown(id);
    if (!result) throw new TRPCError({ code: 'NOT_FOUND' });
    return { clearedChannels: result.clearedChannels };
  },
  async copy(id) {
    try {
      return await copyTokenRoute(id);
    } catch (error) {
      if (error instanceof Error && error.message === '路由不存在') throw new TRPCError({ code: 'NOT_FOUND' });
      throw error;
    }
  },
  async create(input) {
    try {
      return await createRoute(input);
    } catch (error) {
      if (error instanceof RouteCreationError) throw new TRPCError({ code: 'UNPROCESSABLE_CONTENT' });
      throw error;
    }
  },
  update: ({ id, expectedUpdatedAt, ...patch }) => updateRoute(id, patch, expectedUpdatedAt),
  remove: ({ id, expectedUpdatedAt }) => deleteRoute(id, expectedUpdatedAt),
  setEnabled: ({ ids, enabled }) => setRoutesEnabled(ids, enabled),
  createChannels: ({ routeId, channels }) => createRouteChannels(routeId, channels),
  updateChannels: ({ updates }) => updateRouteChannels(updates),
  removeChannel: ({ id, expectedRouteId }) => deleteRouteChannel(id, expectedRouteId),
  retrySync: ({ ids }) => retryRouteChannelSync(ids),
};
