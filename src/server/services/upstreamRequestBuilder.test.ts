import { describe, expect, it } from 'vitest';

import {
  buildClaudeCountTokensUpstreamRequest,
  buildUpstreamEndpointRequest,
} from './upstreamRequestBuilder.js';

describe('upstreamRequestBuilder', () => {
  it('omits authorization for explicitly keyless upstreams', () => {
    const request = buildUpstreamEndpointRequest({
      endpoint: 'chat',
      modelName: 'opencode/local-model',
      stream: false,
      tokenValue: '',
      sitePlatform: 'openai',
      siteUrl: 'http://127.0.0.1:4096',
      openaiBody: {
        model: 'opencode/local-model',
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
    });

    expect(request.headers.Authorization).toBeUndefined();
    expect(request.headers.authorization).toBeUndefined();
    expect(request.headers['x-api-key']).toBeUndefined();
    expect(request.headers['Content-Type']).toBe('application/json');
  });

  it('strips Claude Code billing lines from a non-Claude Messages upstream', () => {
    const request = buildUpstreamEndpointRequest({
      endpoint: 'messages',
      modelName: 'deepseek-v4-flash',
      stream: false,
      tokenValue: 'sk-test',
      sitePlatform: 'generic',
      siteUrl: 'https://relay.example.com',
      openaiBody: { model: 'deepseek-v4-flash', messages: [] },
      claudeOriginalBody: {
        model: 'deepseek-v4-flash',
        max_tokens: 32,
        system: [
          { type: 'text', text: 'x-anthropic-billing-header: cc_version=2.1.1; cch=abc;' },
          { type: 'text', text: 'You are Claude Code' },
        ],
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'claude',
    });
    expect((request.body as Record<string, unknown>).system).toEqual([
      { type: 'text', text: 'You are Claude Code' },
    ]);
  });

  it('marks a Responses-to-Claude translation for the one-hour cache window', () => {
    const request = buildUpstreamEndpointRequest({
      endpoint: 'messages',
      modelName: 'claude-opus-4-6',
      stream: false,
      tokenValue: '',
      sitePlatform: 'generic',
      siteUrl: 'https://api.example.com',
      openaiBody: { model: 'claude-opus-4-6', messages: [{ role: 'user', content: 'hello' }] },
      downstreamFormat: 'responses',
    });
    const messages = (request.body as Record<string, unknown>).messages as Array<Record<string, unknown>>;
    const content = messages[0].content as Array<Record<string, unknown>>;
    expect(content[content.length - 1]).toMatchObject({
      cache_control: { type: 'ephemeral', ttl: '1h' },
    });
  });

  it('injects stream_options.include_usage for streaming chat requests and preserves explicit values', () => {
    const injected = buildUpstreamEndpointRequest({
      endpoint: 'chat',
      modelName: 'gpt-5',
      stream: true,
      tokenValue: 'sk-test',
      sitePlatform: 'openai',
      siteUrl: 'https://api.example.com',
      openaiBody: {
        model: 'gpt-5',
        stream: true,
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
    });
    expect((injected.body as Record<string, unknown>).stream_options).toMatchObject({ include_usage: true });

    const preserved = buildUpstreamEndpointRequest({
      endpoint: 'chat',
      modelName: 'gpt-5',
      stream: true,
      tokenValue: 'sk-test',
      sitePlatform: 'openai',
      siteUrl: 'https://api.example.com',
      openaiBody: {
        model: 'gpt-5',
        stream: true,
        stream_options: { include_usage: false },
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
    });
    expect((preserved.body as Record<string, unknown>).stream_options).toMatchObject({ include_usage: false });

    const nonStreaming = buildUpstreamEndpointRequest({
      endpoint: 'chat',
      modelName: 'gpt-5',
      stream: false,
      tokenValue: 'sk-test',
      sitePlatform: 'openai',
      siteUrl: 'https://api.example.com',
      openaiBody: {
        model: 'gpt-5',
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
    });
    expect((nonStreaming.body as Record<string, unknown>).stream_options).toBeUndefined();
  });

  it('strips chat-only stream_options and keeps the Codex instructions marker on gated responses endpoints', () => {
    const request = buildUpstreamEndpointRequest({
      endpoint: 'responses',
      modelName: 'gpt-6-astra',
      stream: true,
      tokenValue: 'sk-test',
      sitePlatform: 'new-api',
      siteUrl: 'https://anyrouter.top',
      openaiBody: {
        model: 'gpt-6-astra',
        stream: true,
        stream_options: { include_usage: true },
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
    });

    expect(request.path).toBe('/v1/responses');
    expect(request.body.stream_options).toBeUndefined();
    expect(request.body.instructions).toEqual(expect.any(String));
    // 门禁平台走安全归一化（仅补 instructions / 去 chat-only 字段）；
    // 钉 store:false 属于原生 codex 平台的完整处理，不再由站点开关触发。
    expect(request.body.store).toBeUndefined();
  });

  it('carries the Codex prompt_cache_key on gated responses bodies (group-level Codex gate)', () => {
    // Live gate check on a new-api relay: version header, x-codex-* identifiers,
    // include and store each still got 403 "This group only allows Codex
    // clients"; only prompt_cache_key flipped it to a real completion.
    const request = buildUpstreamEndpointRequest({
      endpoint: 'responses',
      modelName: 'gpt-6.2-sol',
      stream: true,
      tokenValue: 'sk-test',
      sitePlatform: 'new-api',
      siteUrl: 'https://anyrouter.top',
      openaiBody: {
        model: 'gpt-6.2-sol',
        stream: true,
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
    });

    expect(request.body.prompt_cache_key).toBe(request.headers.Session_id);
    expect(request.body.prompt_cache_key).toMatch(/^[0-9a-f-]{36}$/i);
  });

  it('leaves official OpenAI responses bodies without a prompt_cache_key', () => {
    // The group-level body gate is a NewAPI-class relay behavior; official
    // OpenAI traffic must stay byte-identical to what it was.
    const request = buildUpstreamEndpointRequest({
      endpoint: 'responses',
      modelName: 'gpt-4.1',
      stream: false,
      tokenValue: 'sk-test',
      sitePlatform: 'openai',
      siteUrl: 'https://api.openai.com',
      openaiBody: {
        model: 'gpt-4.1',
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
    });

    expect(request.body.prompt_cache_key).toBeUndefined();
  });

  it('keeps the Codex fingerprint off the messages and chat faces (face-driven identity)', () => {
    const messagesRequest = buildUpstreamEndpointRequest({
      endpoint: 'messages',
      modelName: 'claude-opus-5',
      stream: true,
      tokenValue: 'sk-test',
      sitePlatform: 'new-api',
      siteUrl: 'https://agentrouter.org',
      openaiBody: {
        model: 'claude-opus-5',
        stream: true,
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
    });

    expect(messagesRequest.path).toBe('/v1/messages');
    // messages 面带 Claude Code 包头（claude-cli），不再叠加 Codex 指纹。
    expect(messagesRequest.headers['User-Agent']).toContain('claude-cli');
    expect(messagesRequest.headers.Originator).toBeUndefined();
    expect(messagesRequest.headers['anthropic-version']).toBeTruthy();

    const chatRequest = buildUpstreamEndpointRequest({
      endpoint: 'chat',
      modelName: 'claude-opus-5',
      stream: true,
      tokenValue: 'sk-test',
      sitePlatform: 'new-api',
      siteUrl: 'https://agentrouter.org',
      openaiBody: {
        model: 'claude-opus-5',
        stream: true,
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
    });

    // chat 面（通用面）不带任何客户端指纹。
    expect(chatRequest.headers['User-Agent'] ?? '').not.toContain('codex_cli_rs');
  });

  it('does not stamp the Claude fingerprint when Claude mode is off', () => {
    const request = buildUpstreamEndpointRequest({
      endpoint: 'chat',
      modelName: 'claude-opus-5',
      stream: true,
      tokenValue: 'sk-test',
      sitePlatform: 'new-api',
      siteUrl: 'https://agentrouter.org',
      openaiBody: {
        model: 'claude-opus-5',
        stream: true,
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
    });

    expect(request.headers['User-Agent'] ?? '').not.toContain('claude-cli');
    expect(request.headers['X-App']).toBeUndefined();
  });

  it('routes Gemini official chat tool history through native generateContent with signed functionCall parts', () => {
    const request = buildUpstreamEndpointRequest({
      endpoint: 'chat',
      modelName: 'gemini-3.5-flash',
      stream: true,
      tokenValue: 'sk-test',
      sitePlatform: 'gemini',
      siteUrl: 'https://generativelanguage.googleapis.com',
      openaiBody: {
        model: 'gemini-3.5-flash',
        stream: true,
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

    expect(request.path).toBe('/v1beta/models/gemini-3.5-flash:streamGenerateContent?alt=sse');
    expect(request.runtime).toMatchObject({
      executor: 'gemini-native',
      action: 'streamGenerateContent',
      modelName: 'gemini-3.5-flash',
      stream: true,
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

  it('passes the official OpenAI SDK user-agent through on the chat face', () => {
    const request = buildUpstreamEndpointRequest({
      endpoint: 'chat',
      modelName: 'deepseek-v4.1-flash',
      stream: true,
      tokenValue: 'sk-test',
      sitePlatform: 'new-api',
      siteUrl: 'https://example.com',
      openaiBody: {
        model: 'deepseek-v4.1-flash',
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
      downstreamHeaders: {
        'user-agent': 'OpenAI/NodeJS 4.80.1',
      },
    });

    expect(request.headers['user-agent']).toBe('OpenAI/NodeJS 4.80.1');
    expect(request.headers['User-Agent']).toBeUndefined();
  });

  it('passes the Python SDK user-agent through as well', () => {
    const request = buildUpstreamEndpointRequest({
      endpoint: 'chat',
      modelName: 'deepseek-v4.1-flash',
      stream: true,
      tokenValue: 'sk-test',
      sitePlatform: 'new-api',
      siteUrl: 'https://example.com',
      openaiBody: {
        model: 'deepseek-v4.1-flash',
        messages: [{ role: 'user', content: 'hello' }],
      },
      downstreamFormat: 'openai',
      downstreamHeaders: {
        'user-agent': 'OpenAI/Python 2.54.0',
      },
    });

    expect(request.headers['user-agent']).toBe('OpenAI/Python 2.54.0');
  });
});
