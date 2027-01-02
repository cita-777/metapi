import { Headers } from 'undici';
import { config } from '../config.js';
import { matchesPayloadRules } from '../services/payloadRules.js';
import { mergeHeadersWithSiteCustomHeaders } from '../services/siteCustomHeaders.js';
import type { SelectedChannel } from '../services/tokenRouter.js';
import { buildOriginalRequestHeaders } from '../services/upstreamRequestBuilder.js';
import { getInputHeader, isHopByHopHeader } from '../shared/headers.js';
import { applyResponsesStorePolicy } from '../transformers/openai/responses/codexCompatibility.js';
import { matchingConversationEndpoint, preservesSub2ApiResponses, usesPlainApiKey } from './originalContent.js';
import { patchOriginalModel } from './originalModel.js';
import type { WebsocketTurn } from './responsesContinuation.js';

export function preservesResponsesWebsocket(selected: SelectedChannel) {
  return selected.site.preserveOriginalContent && usesPlainApiKey(selected);
}

export function originalWebsocketHeaders(selected: SelectedChannel, headers: Record<string, unknown>, accountId?: string) {
  const forwarded = buildOriginalRequestHeaders(headers, 'responses', selected.tokenValue, accountId);
  if (!getInputHeader(headers, 'content-type')) delete forwarded['content-type'];
  if (accountId && config.codexHeaderDefaults.betaFeatures) {
    forwarded['x-codex-beta-features'] ??= config.codexHeaderDefaults.betaFeatures;
  }
  const { site } = selected;
  if (!site.customHeaders) return forwarded;
  const merged = mergeHeadersWithSiteCustomHeaders(site.customHeaders, forwarded, {
    priority: site.customHeadersOverrideRequestHeaders ? 'site' : 'request',
  });
  return Object.fromEntries([...new Headers(merged)].filter(([name]) =>
    !isHopByHopHeader(name) && !name.startsWith('sec-websocket-') && name !== 'content-length'));
}

// 按同一轮的已验证消息判断。补历史、推断 ID 和继承上一轮的字段都需要重新编码。
export function originalWebsocketFrame(
  selected: SelectedChannel, turn: WebsocketTurn, frame: { text: string; body: Record<string, unknown> },
  path: string, requestedModel: string, model: string,
) {
  const { site } = selected;
  const { body, text } = frame;
  if (body.type !== 'response.create' || turn.rebuilt || turn.request.previous_response_id !== body.previous_response_id
    || turn.request.instructions !== body.instructions) return;
  if (!preservesSub2ApiResponses(selected) && applyResponsesStorePolicy(body, site.platform) !== body) return;
  if (!matchingConversationEndpoint('/v1/responses', path) || matchesPayloadRules({
    rules: config.payloadRules, protocol: site.platform, siteId: site.id, modelName: model, requestedModel,
  })) return;
  const patched = patchOriginalModel(text, body, model, 'top');
  if (!patched) return;
  const mode = patched.text === text && requestedModel === model ? 'original' : 'model';
  return { ...patched, path, mode } as const;
}
