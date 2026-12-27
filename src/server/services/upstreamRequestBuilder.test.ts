import { describe, expect, it } from 'vitest';

import {
  buildClaudeCountTokensUpstreamRequest,
  buildOriginalRequestHeaders,
  buildUpstreamEndpointRequest,
} from './upstreamRequestBuilder.js';

describe('upstreamRequestBuilder', () => {
  it.each([
    ['chat', { authorization: 'Bearer fixture' }],
    ['responses', { authorization: 'Bearer fixture' }],
    ['messages', { 'x-api-key': 'fixture', 'anthropic-version': '2023-06-01' }],
    ['gemini', { 'x-goog-api-key': 'fixture' }],
  ] as const)('%s 原样模式不补造客户端身份，也不恢复 Connection 指名的字段', (protocol, required) => {
    const nominated = {
      'User-Agent': 'client', Accept: 'application/json', 'OpenAI-Beta': 'beta', 'X-App': 'app',
      'Anthropic-Version': 'client-version', 'X-Claude-Remote-Session-Id': 'session', 'X-Stainless-Os': 'os',
      'X-OpenAI-Client-Version': 'version', 'ChatGPT-Client-Platform': 'platform', 'OpenAI-Project': 'project',
      'X-Codex-Exclude': 'field', Version: '1.2.3', 'Thread-Id': 'thread', 'X-Goog-Api-Client': 'sdk',
    };
    const source = { ...nominated, Connection: Object.keys(nominated).join(', ').toLowerCase() };
    const expected = { 'content-type': 'application/json', ...required };
    expect(buildOriginalRequestHeaders({}, protocol, 'fixture')).toEqual(expected);
    expect(buildOriginalRequestHeaders(source, protocol, 'fixture')).toEqual(expected);
  });

  it.each(['openai', 'codex'])('Responses 在 %s 过滤 Connection 指定的所有下游头，保留上游生成值', (sitePlatform) => {
    const downstreamHeaders = {
      CoNnEcTion: [' keep-alive, Thread-ID, version , SESSION-id, ', 'x-codex-turn-state, X-OpenAI-Subagent, OpenAI-Beta'],
      connection: ' X-ResponsesAPI-Include-Timing-Metrics, Authorization, Content-Type, X-Stainless-Os ',
      'Thread-Id': 'one-hop', Version: 'one-hop', 'session-id': 'one-hop', 'x-codex-turn-state': 'one-hop',
      'x-openai-subagent': 'one-hop', 'OpenAI-Beta': 'one-hop', 'x-stainless-os': 'one-hop',
      'x-responsesapi-include-timing-metrics': 'one-hop', 'x-codex-window-id': 'window',
    };
    const { headers } = buildUpstreamEndpointRequest({
      endpoint: 'responses', modelName: 'test', stream: true, sitePlatform, tokenValue: 'fixture',
      downstreamFormat: 'responses', openaiBody: {}, responsesOriginalBody: { input: 'hello' }, downstreamHeaders,
    });
    expect(Object.values(headers)).not.toContain('one-hop');
    expect(headers).toMatchObject({
      Authorization: 'Bearer fixture', 'Content-Type': 'application/json', 'x-codex-window-id': 'window',
    });
    if (sitePlatform === 'codex') {
      expect(headers.Version).toBeTruthy();
      expect(headers.Session_id).toBeTruthy();
      expect(headers.Connection).toBe('Keep-Alive');
    }
    expect(downstreamHeaders['Thread-Id']).toBe('one-hop');
  });

  it('Chat 过滤 Connection 点名的普通透传字段，未点名的字段不变', () => {
    const { headers } = buildUpstreamEndpointRequest({
      endpoint: 'chat', modelName: 'test', stream: true, tokenValue: 'fixture', downstreamFormat: 'openai',
      openaiBody: {}, downstreamHeaders: { connection: 'accept-language', 'Accept-Language': 'one-hop', 'user-agent': 'client' },
    });
    expect(headers).not.toHaveProperty('accept-language');
    expect(headers['user-agent']).toBe('client');
  });

  it.each(['messages', 'count_tokens'])('%s 在判断 Claude Code 标识前排除 Connection 指定的字段', (endpoint) => {
    const input = {
      modelName: 'test', sitePlatform: 'claude', tokenValue: 'fixture',
      downstreamHeaders: {
        Connection: ['User-Agent, x-app, X-Claude-Feature, x-stainless-os', 'anthropic-version, x-api-key, content-type'],
        'User-Agent': 'claude-cli/9.9.9', 'X-App': 'one-hop', 'X-Claude-Feature': 'one-hop',
        'X-Stainless-Os': 'one-hop', 'Anthropic-Version': 'one-hop', 'X-Stainless-Lang': 'keep',
      },
    };
    const { headers } = endpoint === 'messages'
      ? buildUpstreamEndpointRequest({ ...input, endpoint, stream: false, downstreamFormat: 'claude', openaiBody: {} })
      : buildClaudeCountTokensUpstreamRequest({ ...input, claudeBody: {} });
    expect(headers).toMatchObject({
      'User-Agent': 'claude-cli/2.1.63 (external, cli)', 'X-App': 'cli', 'X-Stainless-Lang': 'keep',
      'anthropic-version': '2023-06-01', 'x-api-key': 'fixture',
    });
    expect(new Headers(headers).get('content-type')).toBe('application/json');
    expect(Object.values(headers)).not.toContain('one-hop');
  });

  it.each(['keep-alive', 'Upgrade'])('Connection 为 %s 时保留客户端标识', (connection) => {
    const { headers } = buildUpstreamEndpointRequest({
      endpoint: 'responses', modelName: 'test', stream: true, sitePlatform: 'codex', tokenValue: 'fixture',
      downstreamFormat: 'responses', openaiBody: {}, responsesOriginalBody: { input: 'hello' },
      downstreamHeaders: { connection, upgrade: 'websocket', 'Thread-Id': 'keep', 'Session-Id': 'client' },
    });
    expect(headers).toMatchObject({ 'thread-id': 'keep', Session_id: 'client', Connection: 'Keep-Alive' });
    expect(headers).not.toHaveProperty('upgrade');
  });

  const privateHeaders = {
    Authorization: 'Bearer downstream-only', 'X-Api-Key': 'downstream-only', 'X-Goog-Api-Key': 'downstream-only',
    Cookie: 'downstream-only', 'Proxy-Authorization': 'downstream-only', 'X-Forwarded-For': 'downstream-only',
    'X-Real-IP': 'downstream-only', Forwarded: 'downstream-only', 'CF-Connecting-IP': 'downstream-only',
    'X-Codex-Unlisted': 'downstream-only', 'Anthropic-Api-Key': 'downstream-only',
    'X-Claude-Auth-Token': 'downstream-only', 'OpenAI-Api-Key': 'downstream-only',
  };

  it.each([
    { sitePlatform: 'claude', oauthProvider: 'claude' },
    { sitePlatform: 'claude', oauthProvider: undefined },
    { sitePlatform: 'new-api', oauthProvider: undefined },
  ])('Messages 采用 Claude Code 的客户端标识并隔离凭据 ($sitePlatform / $oauthProvider)', ({ sitePlatform, oauthProvider }) => {
    const downstreamHeaders = {
      ...privateHeaders, 'User-Agent': 'claude-cli/9.9.9 (external, cli)', 'X-App': 'fixture-cli',
      'X-Stainless-Os': 'Linux', 'Anthropic-Beta': 'example-beta', 'X-Claude-Feature': 'on',
    };
    const input = { modelName: 'test', sitePlatform, oauthProvider, tokenValue: 'fixture', downstreamHeaders };
    const requests = [
      buildUpstreamEndpointRequest({
        ...input, endpoint: 'messages', stream: true, downstreamFormat: 'claude', openaiBody: { messages: [] },
      }),
      buildClaudeCountTokensUpstreamRequest({ ...input, claudeBody: { messages: [] } }),
    ];
    for (const { headers } of requests) {
      expect(headers).toMatchObject({
        'User-Agent': downstreamHeaders['User-Agent'], 'X-App': 'fixture-cli',
        'X-Stainless-Os': 'Linux', 'X-Stainless-Lang': 'js', 'x-claude-feature': 'on',
        ...(oauthProvider ? { Authorization: 'Bearer fixture' } : { 'x-api-key': 'fixture' }),
      });
      expect(headers['anthropic-beta']).toContain('example-beta');
      expect(headers[oauthProvider ? 'x-api-key' : 'Authorization']).toBeUndefined();
      expect(Object.values(headers).join(' ')).not.toContain('downstream-only');
    }
  });

  it('其他 Messages 客户端维持默认标识', () => {
    const { headers } = buildUpstreamEndpointRequest({
      endpoint: 'messages', modelName: 'test', stream: false, sitePlatform: 'claude', tokenValue: 'fixture',
      downstreamFormat: 'claude', openaiBody: {}, downstreamHeaders: { 'user-agent': 'other claude-cli/1', 'x-app': 'other' },
    });
    expect(headers).toMatchObject({ 'User-Agent': 'claude-cli/2.1.63 (external, cli)', 'X-App': 'cli' });
  });

  it('只在 Messages 上游采用 Claude Code 标识，缺少 x-app 时使用默认值', () => {
    const input = {
      modelName: 'test', stream: true, sitePlatform: 'new-api', tokenValue: 'fixture',
      downstreamFormat: 'openai' as const, openaiBody: { messages: [] },
      downstreamHeaders: { 'user-agent': 'claude-cli/9.9.9', 'thread-id': 'thread', 'anthropic-beta': 'client-beta' },
    };
    const { headers } = buildUpstreamEndpointRequest({ ...input, endpoint: 'messages' });
    expect(headers).toMatchObject({ 'User-Agent': 'claude-cli/9.9.9', 'X-App': 'cli' });
    expect(headers['anthropic-beta']).not.toContain('client-beta');
    expect(headers).not.toHaveProperty('thread-id');
    const chat = buildUpstreamEndpointRequest({ ...input, endpoint: 'chat' });
    expect(chat.headers).not.toHaveProperty('thread-id');
    expect(chat.headers).not.toHaveProperty('x-app');
  });

  it.each(['openai', 'codex'])('Responses 在 %s 保留独立的会话、线程和子任务标识', (sitePlatform) => {
    const identity = {
      'session-id': 'session', 'thread-id': 'thread', 'x-client-request-id': 'request',
      'x-codex-window-id': 'window', 'x-codex-parent-thread-id': 'parent', 'x-openai-subagent': 'review',
      'x-codex-turn-state': 'state', 'x-codex-turn-metadata': 'meta', 'x-codex-beta-features': 'features',
    };
    const { headers } = buildUpstreamEndpointRequest({
      endpoint: 'responses', modelName: 'test', stream: true, sitePlatform, tokenValue: 'fixture',
      downstreamFormat: 'responses', openaiBody: {}, responsesOriginalBody: { input: 'hello' },
      downstreamHeaders: { ...identity, ...privateHeaders, 'x-codex-installation-id': 'downstream-only' },
    });
    expect(headers).toMatchObject(identity);
    expect(Object.values(headers).join(' ')).not.toContain('downstream-only');
    if (sitePlatform === 'codex') expect(headers.Session_id).toBe('session');
  });

  it.each([true, false])('Gemini 工具历史回退到原生接口时只用上游 Key，并保留函数签名 (stream=%s)', (stream) => {
    const request = buildUpstreamEndpointRequest({
      endpoint: 'chat',
      modelName: 'gemini-3.5-flash',
      stream,
      tokenValue: 'sk-test',
      sitePlatform: 'gemini',
      siteUrl: 'https://generativelanguage.googleapis.com',
      downstreamHeaders: privateHeaders,
      openaiBody: {
        model: 'gemini-3.5-flash',
        stream,
        messages: [
          { role: 'system', content: 'You are concise.' },
          { role: 'user', content: 'List files.' },
          {
            role: 'assistant',
            tool_calls: [
              {
                id: 'call_read',
                type: 'function',
                function: {
                  name: 'read',
                  arguments: '{"path":"/tmp/a"}',
                },
              },
            ],
          },
          { role: 'tool', tool_call_id: 'call_read', content: 'file content' },
        ],
        tools: [
          {
            type: 'function',
            function: {
              name: 'read',
              parameters: { type: 'object', properties: {} },
            },
          },
        ],
        tool_choice: 'auto',
      },
      downstreamFormat: 'openai',
    });

    const action = stream ? 'streamGenerateContent' : 'generateContent';
    expect(request.path).toBe(`/v1beta/models/gemini-3.5-flash:${action}${stream ? '?alt=sse' : ''}`);
    const headers = new Headers(request.headers);
    expect(headers.get('x-goog-api-key')).toBe('sk-test');
    expect(headers.has('authorization')).toBe(false);
    expect(headers.has('x-api-key')).toBe(false);
    expect(Object.values(request.headers).join(' ')).not.toContain('downstream-only');
    expect(request.runtime).toMatchObject({
      executor: 'gemini-native',
      action,
      modelName: 'gemini-3.5-flash',
      stream,
    });
    expect(request.body).toHaveProperty('contents');
    expect(request.body).not.toHaveProperty('messages');

    const contents = request.body.contents as Array<{ role: string; parts: Array<Record<string, unknown>> }>;
    const functionCallParts = contents
      .flatMap((content) => content.parts)
      .filter((part) => 'functionCall' in part);

    expect(functionCallParts).toHaveLength(1);
    expect(functionCallParts[0].thoughtSignature).toEqual(expect.any(String));
  });

  it('normalizes single-message OpenAI requests to structured responses input', () => {
    const request = buildUpstreamEndpointRequest({
      endpoint: 'responses',
      modelName: 'upstream-gpt',
      stream: false,
      tokenValue: 'sk-test',
      sitePlatform: 'sub2api',
      siteUrl: 'https://example.com',
      openaiBody: {
        model: 'gpt-5.2',
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
    });

    expect(request.path).toBe('/v1/responses');
    expect(request.headers.accept).toBe('application/json');
    expect(request.body.input).toEqual([
      {
        type: 'message',
        role: 'user',
        content: [{ type: 'input_text', text: 'hello' }],
      },
    ]);
    expect(request.body.store).toBe(false);
  });

  it('Gemini 的 OpenAI 兼容接口仍只使用 Bearer', () => {
    const request = buildUpstreamEndpointRequest({
      endpoint: 'chat', modelName: 'gemini-test', stream: false, tokenValue: 'fixture',
      sitePlatform: 'gemini', siteUrl: 'https://example.com/v1beta/openai',
      openaiBody: { messages: [] }, downstreamFormat: 'openai', downstreamHeaders: privateHeaders,
    });
    expect(request.path).toBe('/chat/completions');
    const headers = new Headers(request.headers);
    expect(headers.get('authorization')).toBe('Bearer fixture');
    expect(headers.has('x-goog-api-key')).toBe(false);
  });

  it('rejects insecure URLs for native Gemini fallback', () => {
    expect(() => buildUpstreamEndpointRequest({
      endpoint: 'chat',
      modelName: 'gemini-3.5-flash',
      stream: false,
      tokenValue: 'sk-test',
      sitePlatform: 'gemini',
      siteUrl: 'http://generativelanguage.googleapis.com',
      openaiBody: {
        model: 'gemini-3.5-flash',
        messages: [
          { role: 'assistant', tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'read', arguments: '{}' } }] },
        ],
      },
      downstreamFormat: 'openai',
    })).toThrow('HTTPS');
  });

  it('forces store=false for sub2api native responses passthrough bodies', () => {
    const request = buildUpstreamEndpointRequest({
      endpoint: 'responses',
      modelName: 'upstream-gpt',
      stream: true,
      tokenValue: 'sk-test',
      sitePlatform: 'sub2api',
      siteUrl: 'https://example.com',
      openaiBody: {},
      downstreamFormat: 'responses',
      responsesOriginalBody: {
        model: 'gpt-5.2',
        input: 'hello',
        store: true,
      },
    });

    expect(request.path).toBe('/v1/responses');
    expect(request.headers.accept).toBe('text/event-stream');
    expect(request.body.input).toEqual([
      {
        type: 'message',
        role: 'user',
        content: [{ type: 'input_text', text: 'hello' }],
      },
    ]);
    expect(request.body.stream).toBe(true);
    expect(request.body.store).toBe(false);
  });

  it('overrides downstream Accept so responses transport mode wins', () => {
    const request = buildUpstreamEndpointRequest({
      endpoint: 'responses',
      modelName: 'upstream-gpt',
      stream: true,
      tokenValue: 'sk-test',
      sitePlatform: 'openai',
      siteUrl: 'https://example.com',
      openaiBody: {
        model: 'gpt-5.2',
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
      downstreamHeaders: {
        accept: 'application/json',
      },
    });

    expect(request.headers.accept).toBe('text/event-stream');
  });

  it('applies a sub2api-style allowlist to generic passthrough headers', () => {
    const request = buildUpstreamEndpointRequest({
      endpoint: 'chat',
      modelName: 'upstream-gpt',
      stream: false,
      tokenValue: 'sk-test',
      sitePlatform: 'sub2api',
      siteUrl: 'https://example.com',
      openaiBody: {
        model: 'gpt-5.2',
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
      downstreamHeaders: {
        accept: 'application/json',
        'accept-language': 'zh-CN',
        'user-agent': 'client-ua/1.0',
        originator: 'codex_cli_rs',
        session_id: 'session-123',
        conversation_id: 'conversation-123',
        'x-codex-turn-state': 'turn-state',
        'x-codex-turn-metadata': 'turn-metadata',
        origin: 'https://client.example',
        referer: 'https://client.example/chat',
        'x-forwarded-for': '203.0.113.1',
        'x-real-ip': '203.0.113.2',
        version: '0.202.0',
        'x-test-header': 'drop-me',
      },
    });

    expect(request.headers.accept).toBe('application/json');
    expect(request.headers['accept-language']).toBe('zh-CN');
    expect(request.headers['user-agent']).toBe('client-ua/1.0');
    expect(request.headers.originator).toBe('codex_cli_rs');
    expect(request.headers.session_id).toBe('session-123');
    expect(request.headers.conversation_id).toBe('conversation-123');
    expect(request.headers['x-codex-turn-state']).toBe('turn-state');
    expect(request.headers['x-codex-turn-metadata']).toBe('turn-metadata');

    expect(request.headers.origin).toBeUndefined();
    expect(request.headers.referer).toBeUndefined();
    expect(request.headers['x-forwarded-for']).toBeUndefined();
    expect(request.headers['x-real-ip']).toBeUndefined();
    expect(request.headers.version).toBeUndefined();
    expect(request.headers['x-test-header']).toBeUndefined();
  });

  it('drops responses-style continuation fields before proxying Claude count_tokens upstream', () => {
    const request = buildClaudeCountTokensUpstreamRequest({
      modelName: 'claude-opus-4-6',
      tokenValue: 'sk-test',
      sitePlatform: 'claude',
      claudeBody: {
        model: 'claude-opus-4-6',
        max_tokens: 256,
        previous_response_id: 'resp_prev_1',
        prompt_cache_key: 'cache-key-1',
        messages: [{ role: 'user', content: 'hello' }],
      },
    });

    expect(request.body).toMatchObject({
      model: 'claude-opus-4-6',
      messages: [{ role: 'user' }],
    });
    expect(request.body).not.toHaveProperty('previous_response_id');
    expect(request.body).not.toHaveProperty('prompt_cache_key');
    expect(request.body).not.toHaveProperty('max_tokens');
    expect(request.body).not.toHaveProperty('maxTokens');
  });

  it('merges body betas with existing anthropic-beta headers for Claude count_tokens', () => {
    const request = buildClaudeCountTokensUpstreamRequest({
      modelName: 'claude-opus-4-6',
      tokenValue: 'sk-test',
      sitePlatform: 'claude',
      claudeBody: {
        model: 'claude-opus-4-6',
        betas: ['beta-from-body'],
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamHeaders: {
        'anthropic-beta': 'header-beta',
      },
    });

    expect(request.headers['anthropic-beta']).toContain('header-beta');
    expect(request.headers['anthropic-beta']).toContain('beta-from-body');
  });
});
