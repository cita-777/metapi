import { describe, expect, it } from 'vitest';

import { createCanonicalRequestEnvelope } from './envelope.js';
import {
  canonicalRequestFromOpenAiBody,
  canonicalRequestToOpenAiChatBody,
} from './openAiRequestBridge.js';

describe('openAiRequestBridge', () => {
  it('parses openai-compatible continuation hints into canonical envelopes', () => {
    const request = canonicalRequestFromOpenAiBody({
      body: {
        model: 'gpt-5',
        stream: false,
        conversation_id: 'conversation-1',
        previous_response_id: 'resp-1',
        prompt_cache_key: 'cache-1',
        metadata: {
          user_id: 'session-1',
          metapi_turn_state: 'turn-state-1',
        },
        messages: [{ role: 'user', content: 'hello' }],
      },
      surface: 'openai-responses',
    });

    expect(request).toMatchObject({
      continuation: {
        sessionId: 'session-1',
        previousResponseId: 'resp-1',
        promptCacheKey: 'cache-1',
        turnState: 'turn-state-1',
      },
    });
  });

  it('builds openai-compatible continuation fields back from canonical envelopes', () => {
    const body = canonicalRequestToOpenAiChatBody({
      operation: 'generate',
      surface: 'openai-chat',
      cliProfile: 'codex',
      requestedModel: 'gpt-5',
      stream: false,
      messages: [{ role: 'user', parts: [{ type: 'text', text: 'hello' }] }],
      continuation: {
        sessionId: 'session-1',
        previousResponseId: 'resp-1',
        promptCacheKey: 'cache-1',
        turnState: 'turn-state-1',
      },
    });

    expect(body).toMatchObject({
      previous_response_id: 'resp-1',
      prompt_cache_key: 'cache-1',
      metadata: {
        user_id: 'session-1',
        metapi_turn_state: 'turn-state-1',
      },
    });
  });

  it('parses metadata and explicit function tool choice from OpenAI-compatible bodies', () => {
    const request = canonicalRequestFromOpenAiBody({
      body: {
        model: 'gpt-5',
        stream: true,
        metadata: { user_id: 'user-1' },
        tools: [{
          type: 'function',
          function: {
            name: 'Glob',
            description: 'Search files',
            strict: true,
            parameters: {
              type: 'object',
              properties: {
                pattern: { type: 'string' },
              },
            },
          },
        }],
        tool_choice: {
          type: 'function',
          function: {
            name: 'Glob',
          },
        },
        messages: [{ role: 'user', content: 'hello' }],
      },
      surface: 'openai-chat',
    });

    expect(request).toMatchObject({
      requestedModel: 'gpt-5',
      stream: true,
      metadata: { user_id: 'user-1' },
      tools: [{
        name: 'Glob',
        description: 'Search files',
        strict: true,
        inputSchema: {
          type: 'object',
          properties: {
            pattern: { type: 'string' },
          },
        },
      }],
      toolChoice: {
        type: 'tool',
        name: 'Glob',
      },
    });
  });

  it('collects continuation session ids from OpenAI-compatible metadata and custom session fields', () => {
    const request = canonicalRequestFromOpenAiBody({
      body: {
        model: 'gpt-5',
        stream: false,
        session_id: 'session-body-1',
        conversation_id: 'conversation-body-1',
        metadata: {
          user_id: 'session-metadata-1',
        },
        messages: [{ role: 'user', content: 'hello' }],
      },
      surface: 'openai-chat',
    });

    expect(request).toMatchObject({
      continuation: {
        sessionId: 'session-metadata-1',
      },
    });
  });

  it('materializes continuation session ids into metadata.user_id without overwriting explicit metadata', () => {
    const body = canonicalRequestToOpenAiChatBody({
      operation: 'generate',
      surface: 'anthropic-messages',
      cliProfile: 'claude_code',
      requestedModel: 'claude-sonnet-4-5',
      stream: false,
      messages: [{ role: 'user', parts: [{ type: 'text', text: 'hello' }] }],
      continuation: {
        sessionId: 'session-bridge-1',
        promptCacheKey: 'cache-1',
      },
      metadata: {
        existing: true,
      },
    });

    expect(body).toMatchObject({
      metadata: {
        existing: true,
        user_id: 'session-bridge-1',
      },
      prompt_cache_key: 'cache-1',
    });
  });

  it('materializes continuation turnState into metadata without overwriting explicit metadata', () => {
    const body = canonicalRequestToOpenAiChatBody({
      operation: 'generate',
      surface: 'openai-chat',
      cliProfile: 'codex',
      requestedModel: 'gpt-5',
      stream: true,
      messages: [{ role: 'user', parts: [{ type: 'text', text: 'hello' }] }],
      continuation: {
        turnState: 'turn-state-2',
      },
      metadata: {
        existing: true,
      },
    });

    expect(body).toMatchObject({
      metadata: {
        existing: true,
        metapi_turn_state: 'turn-state-2',
      },
    });
  });

  it('parses anthropic-shaped tools from compatibility bodies', () => {
    const request = canonicalRequestFromOpenAiBody({
      body: {
        model: 'gpt-5',
        tools: [{
          name: 'Glob',
          description: 'Search files',
          input_schema: {
            type: 'object',
            properties: {
              pattern: { type: 'string' },
            },
          },
        }],
        tool_choice: {
          type: 'tool',
          name: 'Glob',
        },
        messages: [{ role: 'user', content: 'hello' }],
      },
      surface: 'openai-chat',
    });

    expect(request.tools).toEqual([{
      name: 'Glob',
      description: 'Search files',
      inputSchema: {
        type: 'object',
        properties: {
          pattern: { type: 'string' },
        },
      },
    }]);
    expect(request.toolChoice).toEqual({
      type: 'tool',
      name: 'Glob',
    });
  });

  it('builds metadata back into OpenAI chat requests', () => {
    const body = canonicalRequestToOpenAiChatBody({
      operation: 'generate',
      surface: 'openai-chat',
      cliProfile: 'generic',
      requestedModel: 'gpt-5',
      stream: false,
      messages: [{ role: 'user', parts: [{ type: 'text', text: 'hello' }] }],
      metadata: { user_id: 'user-1' },
      toolChoice: {
        type: 'tool',
        name: 'Glob',
      },
      tools: [{
        name: 'Glob',
        strict: true,
        inputSchema: {
          type: 'object',
          properties: {
            pattern: { type: 'string' },
          },
        },
      }],
    });

    expect(body).toMatchObject({
      model: 'gpt-5',
      metadata: { user_id: 'user-1' },
      tool_choice: {
        type: 'function',
        function: {
          name: 'Glob',
        },
      },
      tools: [{
        type: 'function',
        function: {
          name: 'Glob',
          strict: true,
          parameters: {
            type: 'object',
            properties: {
              pattern: { type: 'string' },
            },
          },
        },
      }],
    });
  });

  it('round-trips include continuity metadata back into OpenAI-compatible bodies', () => {
    const request = canonicalRequestFromOpenAiBody({
      body: {
        model: 'gpt-5',
        stream: true,
        include: ['reasoning.encrypted_content', 'message.input_image.image_url'],
        reasoning: {
          effort: 'high',
        },
        messages: [{ role: 'user', content: 'hello' }],
      },
      surface: 'openai-responses',
    });

    const body = canonicalRequestToOpenAiChatBody(request);

    expect(body).toMatchObject({
      model: 'gpt-5',
      reasoning_effort: 'high',
      include: ['reasoning.encrypted_content', 'message.input_image.image_url'],
    });
  });

  it('preserves extra fields on tool-shaped raw tool_choice objects', () => {
    const request = canonicalRequestFromOpenAiBody({
      body: {
        model: 'gpt-5',
        tool_choice: {
          type: 'tool',
          name: 'browser',
          mode: 'required',
          disable_parallel_tool_use: true,
        },
        messages: [{ role: 'user', content: 'hello' }],
      },
      surface: 'openai-responses',
    });

    const body = canonicalRequestToOpenAiChatBody(request);

    expect(body.tool_choice).toEqual({
      type: 'tool',
      name: 'browser',
      mode: 'required',
      disable_parallel_tool_use: true,
    });
  });

  it('preserves structured tool outputs and top-level attachments through canonical round-trips', () => {
    const request = createCanonicalRequestEnvelope({
      requestedModel: 'gpt-5',
      surface: 'openai-chat',
      attachments: [{
        kind: 'file',
        fileId: 'file-top-level',
      }],
      messages: [{
        role: 'tool',
        parts: [{
          type: 'tool_result',
          toolCallId: 'call_1',
          resultContent: [
            { type: 'text', text: 'tool result' },
            { type: 'image_url', image_url: { url: 'https://example.com/tool.png' } },
          ],
        } as any],
      }],
    });

    const body = canonicalRequestToOpenAiChatBody(request);

    expect(body.attachments).toEqual([{
      kind: 'file',
      fileId: 'file-top-level',
    }]);
    expect(body.messages).toEqual([{
      role: 'tool',
      tool_call_id: 'call_1',
      content: [
        { type: 'text', text: 'tool result' },
        { type: 'image_url', image_url: { url: 'https://example.com/tool.png' } },
      ],
    }]);
  });

  it('preserves richer Responses tools, raw tool_choice, assistant phase, and reasoning signatures through canonical round-trips', () => {
    const request = canonicalRequestFromOpenAiBody({
      body: {
        model: 'gpt-5',
        parallel_tool_calls: false,
        tools: [
          {
            type: 'custom',
            name: 'browser',
            description: 'browse the web',
            format: { type: 'text' },
          },
          {
            type: 'image_generation',
            background: 'transparent',
          },
        ],
        tool_choice: {
          type: 'allowed_tools',
          mode: 'auto',
          tools: [{ type: 'custom', name: 'browser' }],
        },
        messages: [
          {
            role: 'assistant',
            phase: 'analysis',
            reasoning_signature: 'sig_123',
            content: 'thinking',
          },
          {
            role: 'user',
            content: 'hello',
          },
        ],
      },
      surface: 'openai-responses',
    });

    const body = canonicalRequestToOpenAiChatBody(request);

    expect(body.parallel_tool_calls).toBe(false);
    expect(body.tools).toEqual([
      {
        type: 'custom',
        name: 'browser',
        description: 'browse the web',
        format: { type: 'text' },
      },
      {
        type: 'image_generation',
        background: 'transparent',
      },
    ]);
    expect(body.tool_choice).toEqual({
      type: 'allowed_tools',
      mode: 'auto',
      tools: [{ type: 'custom', name: 'browser' }],
    });
    expect(body.messages).toMatchObject([
      {
        role: 'assistant',
        phase: 'analysis',
        reasoning_signature: 'sig_123',
        content: 'thinking',
      },
      {
        role: 'user',
        content: 'hello',
      },
    ]);
  });

  it('writes raw canonical tool types back into OpenAI-compatible bodies when the raw payload omits the discriminator', () => {
    const request = createCanonicalRequestEnvelope({
      requestedModel: 'gpt-5',
      surface: 'openai-responses',
      tools: [{
        type: 'custom',
        raw: {
          name: 'browser',
          description: 'browse the web',
          format: { type: 'text' },
        },
      }],
    });

    const body = canonicalRequestToOpenAiChatBody(request);

    expect(body.tools).toEqual([{
      type: 'custom',
      name: 'browser',
      description: 'browse the web',
      format: { type: 'text' },
    }]);
  });
});

it('规范请求往返保留图文顺序、分辨率和结构化输出', () => {
  const body = {
    model: 'model',
    messages: [{ role: 'user', content: [
      { type: 'text', text: ' before ' },
      { type: 'image_url', image_url: { url: 'https://example.com/cat.jpg', detail: 'high' } },
      { type: 'text', text: ' after ' },
    ] }],
    response_format: { type: 'json_schema', json_schema: { name: 'answer', schema: { type: 'object' } } },
  };
  const canonical = canonicalRequestFromOpenAiBody({ body, surface: 'openai-chat' });
  expect(canonicalRequestToOpenAiChatBody(canonical)).toMatchObject(body);
});
