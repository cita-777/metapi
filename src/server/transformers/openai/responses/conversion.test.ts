import { describe, expect, it } from 'vitest';
import { protocolRecords } from '../../../test-fixtures/protocol/serialized.js';

import { anthropicMessagesInbound } from '../../anthropic/messages/inbound.js';
import { convertOpenAiBodyToAnthropicMessagesBody } from '../../anthropic/messages/conversion.js';
import {
  convertOpenAiBodyToResponsesBody,
  convertResponsesBodyToOpenAiBody,
  sanitizeResponsesBodyForProxy,
} from './conversion.js';
import {
  buildResponsesCompatibilityBodies,
  buildResponsesCompatibilityHeaderCandidates,
  convertOpenAiBodyToResponsesBody as convertOpenAiBodyToResponsesBodyViaCompatibility,
  normalizeResponsesInputForCompatibility as normalizeResponsesInputForCompatibilityViaCompatibility,
  normalizeResponsesMessageContent as normalizeResponsesMessageContentViaCompatibility,
  sanitizeResponsesBodyForProxy as sanitizeResponsesBodyForProxyViaCompatibility,
  shouldRetryResponsesCompatibility,
} from './compatibility.js';
import {
  normalizeResponsesInputForCompatibility,
  normalizeResponsesMessageContent,
} from './conversion.js';

describe('responses conversion single source of truth', () => {
  it('exports shared conversion helpers from one implementation', () => {
    expect(normalizeResponsesInputForCompatibilityViaCompatibility).toBe(normalizeResponsesInputForCompatibility);
    expect(
      normalizeResponsesMessageContentViaCompatibility(
        [{ type: 'text', text: 'hello' }],
        'user',
      ),
    ).toEqual(
      normalizeResponsesMessageContent(
        'user',
        [{ type: 'text', text: 'hello' }],
      ),
    );
    expect(convertOpenAiBodyToResponsesBodyViaCompatibility).toBe(convertOpenAiBodyToResponsesBody);
    expect(sanitizeResponsesBodyForProxyViaCompatibility).toBe(sanitizeResponsesBodyForProxy);
  });

  it('preserves extra properties when normalizing role-only message items', () => {
    expect(normalizeResponsesInputForCompatibility([
      {
        role: 'assistant',
        content: 'done',
        id: 'msg_1',
        status: 'completed',
      },
    ])).toEqual([
      {
        type: 'message',
        role: 'assistant',
        content: [{ type: 'output_text', text: 'done' }],
        id: 'msg_1',
        status: 'completed',
      },
    ]);
  });

  it('filters whitespace-only string entries from normalized responses input arrays', () => {
    expect(normalizeResponsesInputForCompatibility([
      'hello',
      '   ',
      {
        role: 'user',
        content: 'world',
      },
    ])).toEqual([
      {
        type: 'message',
        role: 'user',
        content: [{ type: 'input_text', text: 'hello' }],
      },
      {
        type: 'message',
        role: 'user',
        content: [{ type: 'input_text', text: 'world' }],
      },
    ]);
  });

  it('falls back to non-empty text and image sources when earlier compatibility fields are blank', () => {
    const normalized = normalizeResponsesInputForCompatibility([
      {
        role: 'assistant',
        content: '',
        text: 'done',
      },
      {
        role: 'user',
        content: [
          { type: 'text', text: '   ', content: 'hello' },
          { type: 'image_url', image_url: '   ', url: 'https://example.com/image.png' },
        ],
      },
    ]);

    expect(normalized).toEqual([
      expect.objectContaining({
        type: 'message',
        role: 'assistant',
        text: 'done',
        content: [{ type: 'output_text', text: 'done' }],
      }),
      expect.objectContaining({
        type: 'message',
        role: 'user',
        content: [
          expect.objectContaining({
            type: 'input_text',
            text: 'hello',
            content: 'hello',
          }),
          expect.objectContaining({
            type: 'input_image',
            image_url: 'https://example.com/image.png',
            url: 'https://example.com/image.png',
          }),
        ],
      }),
    ]);
  });
});

describe('sanitizeResponsesBodyForProxy', () => {
  it('preserves newer Responses request fields needed by the proxy', () => {
    const result = sanitizeResponsesBodyForProxy(
      {
        model: 'gpt-5',
        input: 'hello',
        safety_identifier: 'safe-user-1',
        max_tool_calls: 3,
        prompt_cache_key: 'cache-key',
        prompt_cache_retention: { scope: 'session' },
        stream_options: { include_obfuscation: true },
        background: true,
        text: { format: { type: 'text' }, verbosity: 'high' },
        top_logprobs: 2,
      },
      'gpt-5',
      true,
    );

    expect(result).toMatchObject({
      model: 'gpt-5',
      stream: true,
      safety_identifier: 'safe-user-1',
      max_tool_calls: 3,
      prompt_cache_key: 'cache-key',
      prompt_cache_retention: { scope: 'session' },
      stream_options: { include_obfuscation: true },
      background: true,
      text: { format: { type: 'text' }, verbosity: 'high' },
      top_logprobs: 2,
    });
  });

  it('normalizes current Responses inbound parity fields', () => {
    const result = sanitizeResponsesBodyForProxy(
      {
        input: 'hello',
        safety_identifier: '  safe-user-4  ',
        max_tool_calls: '5',
        prompt_cache_key: '  cache-key-2 ',
        prompt_cache_retention: ' 24h ',
        stream_options: { include_obfuscation: 'true', extra: 'keep-me' },
        background: 'false',
        text: { format: { type: 'text' }, verbosity: ' high ' },
        truncation: ' auto ',
        previous_response_id: ' resp_prev_2 ',
        include: [' reasoning.encrypted_content ', '', 123, 'message.input_image.image_url'],
        top_logprobs: '7',
        user: '  user-456 ',
        service_tier: ' priority ',
      },
      'gpt-5',
      false,
    );

    expect(result).toMatchObject({
      model: 'gpt-5',
      stream: false,
      safety_identifier: 'safe-user-4',
      max_tool_calls: 5,
      prompt_cache_key: 'cache-key-2',
      prompt_cache_retention: '24h',
      stream_options: { include_obfuscation: true, extra: 'keep-me' },
      background: false,
      text: { format: { type: 'text' }, verbosity: 'high' },
      truncation: 'auto',
      previous_response_id: 'resp_prev_2',
      include: ['reasoning.encrypted_content', 'message.input_image.image_url'],
      top_logprobs: 7,
      user: 'user-456',
      service_tier: 'priority',
    });
  });

  it('defaults encrypted reasoning include when reasoning is requested without an explicit include list on the codex responses surface', () => {
    const result = sanitizeResponsesBodyForProxy(
      {
        model: 'gpt-5',
        input: 'hello',
        reasoning: {
          effort: 'high',
          summary: 'auto',
        },
      },
      'gpt-5',
      false,
      { defaultEncryptedReasoningInclude: true },
    );

    expect(result).toMatchObject({
      include: ['reasoning.encrypted_content'],
      reasoning: {
        effort: 'high',
        summary: 'auto',
      },
    });
  });

  it('does not inject default include on generic responses requests when the codex surface default is disabled', () => {
    const result = sanitizeResponsesBodyForProxy(
      {
        model: 'gpt-5',
        input: 'hello',
        reasoning: {
          effort: 'high',
          summary: 'auto',
        },
      },
      'gpt-5',
      false,
    );

    expect(result.include).toBeUndefined();
  });

  it('defaults encrypted reasoning include on codex responses requests even without explicit reasoning config', () => {
    const result = sanitizeResponsesBodyForProxy(
      {
        model: 'gpt-5',
        input: 'hello',
      },
      'gpt-5',
      false,
      { defaultEncryptedReasoningInclude: true },
    );

    expect(result).toMatchObject({
      include: ['reasoning.encrypted_content'],
    });
  });

  it('respects an explicit empty include list when the codex responses default is enabled', () => {
    const result = sanitizeResponsesBodyForProxy(
      {
        model: 'gpt-5',
        input: 'hello',
        reasoning: {
          effort: 'high',
          summary: 'auto',
        },
        include: [],
      },
      'gpt-5',
      false,
      { defaultEncryptedReasoningInclude: true },
    );

    expect(result).toMatchObject({
      include: [],
      reasoning: {
        effort: 'high',
        summary: 'auto',
      },
    });
  });

  it('respects an explicit custom include list when the codex responses default is enabled', () => {
    const result = sanitizeResponsesBodyForProxy(
      {
        model: 'gpt-5',
        input: 'hello',
        reasoning: {
          effort: 'high',
          summary: 'auto',
        },
        include: ['message.input_image.image_url'],
      },
      'gpt-5',
      false,
      { defaultEncryptedReasoningInclude: true },
    );

    expect(result).toMatchObject({
      include: ['message.input_image.image_url'],
      reasoning: {
        effort: 'high',
        summary: 'auto',
      },
    });
  });

  it('preserves unknown top-level fields while still normalizing known compatibility fields', () => {
    const result = sanitizeResponsesBodyForProxy(
      {
        model: 'gpt-5',
        input: 'hello',
        max_completion_tokens: 256,
        custom_vendor_flag: 'keep-me',
      },
      'gpt-5',
      false,
    );

    expect(result).toMatchObject({
      model: 'gpt-5',
      stream: false,
      custom_vendor_flag: 'keep-me',
      max_output_tokens: 256,
    });
    expect(result.max_completion_tokens).toBeUndefined();
  });

  it('normalizes failed input item statuses before proxying Responses requests', () => {
    const result = sanitizeResponsesBodyForProxy(
      {
        model: 'gpt-5',
        input: [
          {
            role: 'assistant',
            status: 'failed',
            content: [
              {
                type: 'output_text',
                text: 'tool step failed',
              },
            ],
          },
          {
            type: 'function_call',
            call_id: 'call_1',
            name: 'lookup_weather',
            arguments: '{"city":"Shanghai"}',
            status: 'failed',
          },
          {
            type: 'function_call_output',
            call_id: 'call_1',
            output: '{"error":"timeout"}',
            status: 'completed',
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.input).toEqual([
      {
        type: 'message',
        role: 'assistant',
        status: 'incomplete',
        content: [
          {
            type: 'output_text',
            text: 'tool step failed',
          },
        ],
      },
      {
        type: 'function_call',
        call_id: 'call_1',
        name: 'lookup_weather',
        arguments: '{"city":"Shanghai"}',
        status: 'incomplete',
      },
      {
        type: 'function_call_output',
        call_id: 'call_1',
        output: '{"error":"timeout"}',
        status: 'completed',
      },
    ]);
  });

  it('drops unsupported input item statuses before proxying Responses requests', () => {
    const result = sanitizeResponsesBodyForProxy(
      {
        model: 'gpt-5',
        input: [
          {
            type: 'message',
            role: 'user',
            status: 'errored',
            content: 'hello',
          },
          {
            type: 'function_call',
            call_id: 'call_2',
            name: 'lookup_weather',
            arguments: '{}',
            status: 'invalid',
          },
          {
            type: 'reasoning',
            id: 'rs_1',
            status: 'broken',
            summary: [],
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.input).toEqual([
      {
        type: 'message',
        role: 'user',
        content: [
          {
            type: 'input_text',
            text: 'hello',
          },
        ],
      },
      {
        type: 'function_call',
        call_id: 'call_2',
        name: 'lookup_weather',
        arguments: '{}',
      },
      {
        type: 'reasoning',
        id: 'rs_1',
        summary: [],
      },
    ]);
  });

  it('drops blank tool calls before proxying Responses requests while preserving follow-up tool outputs', () => {
    const result = sanitizeResponsesBodyForProxy(
      {
        model: 'gpt-5',
        input: [
          {
            type: 'function_call',
            call_id: 'call_blank',
            name: '   ',
            arguments: '{"city":"Shanghai"}',
          },
          {
            type: 'function_call_output',
            call_id: 'call_blank',
            output: '{"temp":22}',
          },
          {
            type: 'message',
            role: 'assistant',
            content: [
              {
                type: 'output_text',
                text: 'continue normally',
              },
            ],
          },
          {
            type: 'function_call_output',
            call_id: 'call_missing',
            output: 'orphaned output',
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.input).toEqual([
      {
        type: 'function_call_output',
        call_id: 'call_blank',
        output: '{"temp":22}',
      },
      {
        type: 'message',
        role: 'assistant',
        content: [
          {
            type: 'output_text',
            text: 'continue normally',
          },
        ],
      },
      {
        type: 'function_call_output',
        call_id: 'call_missing',
        output: 'orphaned output',
      },
    ]);
  });
});

describe('convertOpenAiBodyToResponsesBody', () => {
  it('emits an empty summary when only a reasoning signature is available', () => {
    const result = convertOpenAiBodyToResponsesBody({
      messages: [{ role: 'assistant', content: 'done', reasoning_signature: 'synthetic' }],
    }, 'gpt-5', false);

    expect(result.input).toEqual([
      { type: 'reasoning', encrypted_content: 'synthetic', summary: [] },
      { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'done' }] },
    ]);
  });

  it('maps OpenAI chat file blocks into Responses input_file blocks', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [
          {
            role: 'user',
            content: [
              {
                type: 'file',
                file: {
                  file_id: 'file-metapi-demo',
                },
              },
              {
                type: 'file',
                file: {
                  filename: 'notes.md',
                  file_data: Buffer.from('# hello').toString('base64'),
                },
              },
            ],
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.input).toEqual([
      {
        type: 'message',
        role: 'user',
        content: [
          {
            type: 'input_file',
            file_id: 'file-metapi-demo',
          },
          {
            type: 'input_file',
            filename: 'notes.md',
            file_data: `data:text/markdown;base64,${Buffer.from('# hello').toString('base64')}`,
          },
        ],
      },
    ]);
  });

  it('maps extra request fields and preserves custom/image_generation tools', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [{ role: 'user', content: 'draw a cat' }],
        safety_identifier: 'safe-user-2',
        max_tool_calls: 2,
        prompt_cache_key: 'prompt-key',
        prompt_cache_retention: { scope: 'workspace' },
        stream_options: { include_obfuscation: true },
        background: false,
        verbosity: 'low',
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
            size: '1024x1024',
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result).toMatchObject({
      model: 'gpt-5',
      stream: false,
      safety_identifier: 'safe-user-2',
      max_tool_calls: 2,
      prompt_cache_key: 'prompt-key',
      prompt_cache_retention: { scope: 'workspace' },
      stream_options: { include_obfuscation: true },
      background: false,
      text: { verbosity: 'low' },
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
          size: '1024x1024',
        },
      ],
    });
  });

  it('normalizes and preserves field parity when converting from OpenAI-compatible input', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [{ role: 'user', content: 'hello' }],
        safety_identifier: '  safe-user-5 ',
        max_tool_calls: '6',
        prompt_cache_key: '  cache-key-3 ',
        prompt_cache_retention: ' in-memory ',
        stream_options: { include_obfuscation: 'false' },
        background: 'true',
        verbosity: ' medium ',
        truncation: ' disabled ',
        previous_response_id: ' resp_prev_3 ',
        include: 'reasoning.encrypted_content',
        top_logprobs: '4',
        user: ' user-789 ',
        service_tier: ' flex ',
      },
      'gpt-5',
      true,
    );

    expect(result).toMatchObject({
      model: 'gpt-5',
      stream: true,
      safety_identifier: 'safe-user-5',
      max_tool_calls: 6,
      prompt_cache_key: 'cache-key-3',
      prompt_cache_retention: 'in-memory',
      stream_options: { include_obfuscation: false },
      background: true,
      text: { verbosity: 'medium' },
      truncation: 'disabled',
      previous_response_id: 'resp_prev_3',
      include: ['reasoning.encrypted_content'],
      top_logprobs: 4,
      user: 'user-789',
      service_tier: 'flex',
    });
  });

  it('does not inject default include when converting non-responses OpenAI input into Responses bodies', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [{ role: 'user', content: 'hello' }],
      },
      'gpt-5',
      true,
    );

    expect(result.include).toBeUndefined();
  });

  it('does not synthesize max_output_tokens when chat-style input omits all token-limit fields', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [{ role: 'user', content: 'hello' }],
      },
      'gpt-5',
      false,
    );

    expect(result.max_output_tokens).toBeUndefined();
  });

  it('preserves explicit chat token limits when converting to Responses bodies', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [{ role: 'user', content: 'hello' }],
        max_tokens: 64,
      },
      'gpt-5',
      false,
    );

    expect(result.max_output_tokens).toBe(64);
  });

  it('uses sub2api-compatible placeholders for empty tool arguments and empty tool outputs', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [
          {
            role: 'assistant',
            tool_calls: [
              {
                id: 'call_empty_1',
                type: 'function',
                function: {
                  name: 'lookup_weather',
                  arguments: '',
                },
              },
            ],
          },
          {
            role: 'tool',
            tool_call_id: 'call_empty_1',
            content: '',
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.input).toEqual([
      {
        type: 'function_call',
        call_id: 'call_empty_1',
        name: 'lookup_weather',
        arguments: '{}',
      },
      {
        type: 'function_call_output',
        call_id: 'call_empty_1',
        output: '(empty)',
      },
    ]);
  });

  it('maps OpenAI file-style content blocks into inline-only Responses input_file blocks', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [
          {
            role: 'user',
            content: [
              { type: 'text', text: 'summarize this file' },
              {
                type: 'file',
                file_id: 'file_local_123',
                filename: 'report.pdf',
                mime_type: 'application/pdf',
                file_data: 'JVBERi0xLjQK',
              },
            ],
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.input).toEqual([
      {
        type: 'message',
        role: 'user',
        content: [
          { type: 'input_text', text: 'summarize this file' },
          {
            type: 'input_file',
            filename: 'report.pdf',
            file_data: 'data:application/pdf;base64,JVBERi0xLjQK',
          },
        ],
      },
    ]);
  });

  it('preserves structured tool outputs and assistant phase when converting Responses bodies to OpenAI-compatible messages', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: [
          {
            type: 'function_call',
            call_id: 'call_1',
            name: 'lookup_weather',
            arguments: '{"city":"Shanghai"}',
          },
          {
            type: 'function_call_output',
            call_id: 'call_1',
            output: [
              {
                type: 'output_text',
                text: 'tool result',
              },
              {
                type: 'input_image',
                image_url: 'https://example.com/tool.png',
              },
            ],
          },
          {
            type: 'message',
            role: 'assistant',
            phase: 'analysis',
            content: [
              {
                type: 'output_text',
                text: 'done',
              },
            ],
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.messages).toEqual([
      {
        role: 'assistant',
        content: '',
        tool_calls: [{
          id: 'call_1',
          type: 'function',
          function: {
            name: 'lookup_weather',
            arguments: '{"city":"Shanghai"}',
          },
        }],
      },
      {
        role: 'tool',
        tool_call_id: 'call_1',
        content: [
          {
            type: 'text',
            text: 'tool result',
          },
          {
            type: 'image_url',
            image_url: { url: 'https://example.com/tool.png' },
          },
        ],
      },
      {
        role: 'assistant',
        phase: 'analysis',
        content: [{
          type: 'text',
          text: 'done',
        }],
      },
    ]);
  });

  it('drops tool outputs that do not have a matching prior tool call when converting to OpenAI-compatible messages', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: [
          {
            type: 'function_call_output',
            call_id: 'call_missing',
            output: 'orphaned tool result',
          },
          {
            type: 'message',
            role: 'assistant',
            content: [
              {
                type: 'output_text',
                text: 'continue normally',
              },
            ],
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.messages).toEqual([
      {
        role: 'assistant',
        content: [
          {
            type: 'text',
            text: 'continue normally',
          },
        ],
      },
    ]);
  });

  it('drops tool outputs whose prior tool call cannot be converted into an OpenAI-compatible tool call', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: [
          {
            type: 'function_call',
            call_id: 'call_invalid',
            name: '   ',
            arguments: '{"plan":true}',
          },
          {
            type: 'function_call_output',
            call_id: 'call_invalid',
            output: 'unsupported call',
          },
          {
            type: 'message',
            role: 'assistant',
            content: [
              {
                type: 'output_text',
                text: 'continue normally',
              },
            ],
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.messages).toEqual([
      {
        role: 'assistant',
        content: [
          {
            type: 'text',
            text: 'continue normally',
          },
        ],
      },
    ]);
  });

  it('shortens long MCP tool names consistently across tools, tool_choice and assistant tool calls', () => {
    const sharedSuffix = 'server__execute_super_long_nested_tool_name_that_needs_shortening';
    const firstName = `mcp__alpha_workspace__${sharedSuffix}`;
    const secondName = `mcp__beta_workspace__${sharedSuffix}`;

    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [
          {
            role: 'assistant',
            tool_calls: [
              {
                id: 'call_1',
                type: 'function',
                function: {
                  name: firstName,
                  arguments: '{"city":"shanghai"}',
                },
              },
            ],
          },
          {
            role: 'tool',
            tool_call_id: 'call_1',
            content: 'done',
          },
        ],
        tools: [
          {
            type: 'function',
            function: {
              name: firstName,
              parameters: { type: 'object' },
            },
          },
          {
            type: 'function',
            function: {
              name: secondName,
              parameters: { type: 'object' },
            },
          },
        ],
        tool_choice: {
          type: 'function',
          function: {
            name: secondName,
          },
        },
      },
      'gpt-5',
      false,
    );

    const toolNames = protocolRecords(result.tools).map((tool) => {
      if (typeof tool.name !== 'string') throw new TypeError('工具缺少名称');
      return tool.name;
    });
    const assistantCall = protocolRecords(result.input).find(item => item.type === 'function_call');

    expect(toolNames).toHaveLength(2);
    expect(toolNames[0].length).toBeLessThanOrEqual(64);
    expect(toolNames[1].length).toBeLessThanOrEqual(64);
    expect(toolNames[0].startsWith('mcp__')).toBe(true);
    expect(toolNames[1].startsWith('mcp__')).toBe(true);
    expect(toolNames[0]).not.toBe(toolNames[1]);
    expect(result.tool_choice).toEqual({
      type: 'function',
      name: toolNames[1],
    });
    expect(assistantCall).toMatchObject({
      type: 'function_call',
      name: toolNames[0],
    });
  });

  it('maps legacy chat functions, function_call and role:function messages into Responses request fields', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [
          { role: 'user', content: 'lookup weather' },
          { role: 'function', name: 'legacy_weather', content: '{"temp":21}' },
        ],
        functions: [
          {
            name: 'legacy_weather',
            description: 'Lookup weather',
            parameters: {
              type: 'object',
              properties: { city: { type: 'string' } },
            },
          },
        ],
        function_call: { name: 'legacy_weather' },
      },
      'gpt-5',
      false,
    );

    expect(result.tools).toEqual([
      {
        type: 'function',
        name: 'legacy_weather',
        description: 'Lookup weather',
        parameters: {
          type: 'object',
          properties: { city: { type: 'string' } },
        },
      },
    ]);
    expect(result.tool_choice).toEqual({
      type: 'function',
      name: 'legacy_weather',
    });
    expect(result.input).toEqual([
      {
        type: 'message',
        role: 'user',
        content: [{ type: 'input_text', text: 'lookup weather' }],
      },
      {
        type: 'function_call_output',
        call_id: 'legacy_weather',
        output: '{"temp":21}',
      },
    ]);
  });

  it('preserves OpenAI web_search and google_search server tools in Responses request bodies', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [{ role: 'user', content: 'search docs' }],
        tools: [
          { type: 'web_search_preview', search_context_size: 'low' },
          { type: 'google_search', max_results: 3 },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.tools).toEqual([
      { type: 'web_search_preview', search_context_size: 'low', name: 'web_search' },
      { type: 'web_search', max_results: 3, name: 'web_search' },
    ]);
  });

  it('drops function tools with blank names when converting OpenAI-compatible input into Responses bodies', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [{ role: 'user', content: 'hello' }],
        tools: [
          {
            type: 'function',
            function: {
              name: '   ',
              parameters: { type: 'object' },
            },
          },
          {
            type: 'function',
            function: {
              name: 'lookup_weather',
              parameters: { type: 'object' },
            },
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.tools).toEqual([
      {
        type: 'function',
        name: 'lookup_weather',
        parameters: { type: 'object' },
      },
    ]);
  });

  it('drops all-invalid function tools instead of forwarding blank names into Responses bodies', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [{ role: 'user', content: 'hello' }],
        tools: [
          {
            type: 'function',
            function: {
              name: '   ',
              parameters: { type: 'object' },
            },
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.tools).toEqual([]);
  });
});

describe('convertResponsesBodyToOpenAiBody', () => {
  it.each([
    { role: 'assistant', content: '' },
    { role: 'assistant', content: ' ' },
    { role: 'assistant', content: [] },
    { role: 'assistant', type: 'message' },
  ])('skips empty assistant placeholders without breaking Chat or Messages tool pairs: %j', (placeholder) => {
    const chat = convertResponsesBodyToOpenAiBody({
      input: [
        { role: 'user', content: 'Check the sample' },
        { type: 'reasoning', id: 'rs_test', summary: [], encrypted_content: 'synthetic' },
        placeholder,
        { type: 'function_call', call_id: 'call_1', name: 'inspect_sample', arguments: '{}' },
        { type: 'function_call_output', call_id: 'call_1', output: 'ok' },
      ],
    }, 'gpt-5', false);

    expect(chat.messages).toMatchObject([
      { role: 'user' },
      { role: 'assistant', reasoning_signature: 'synthetic' },
      { role: 'assistant', tool_calls: [{ id: 'call_1', function: { name: 'inspect_sample' } }] },
      { role: 'tool', tool_call_id: 'call_1', content: 'ok' },
    ]);
    expect(convertOpenAiBodyToAnthropicMessagesBody(chat, 'claude', false).messages).toMatchObject([
      { role: 'user' },
      { role: 'assistant', content: [{ type: 'tool_use', id: 'call_1', name: 'inspect_sample' }] },
      { role: 'user', content: [{ type: 'tool_result', tool_use_id: 'call_1', content: 'ok' }] },
    ]);
  });

  it('maps Responses input_file blocks back into OpenAI chat file blocks', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: [
          {
            type: 'message',
            role: 'user',
            content: [
              { type: 'input_file', file_id: 'file-metapi-demo' },
              {
                type: 'input_file',
                filename: 'paper.pdf',
                file_data: Buffer.from('%PDF-demo').toString('base64'),
              },
            ],
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.messages).toEqual([
      {
        role: 'user',
        content: [
          {
            type: 'file',
            file: {
              file_id: 'file-metapi-demo',
            },
          },
          {
            type: 'file',
            file: {
              filename: 'paper.pdf',
              file_data: Buffer.from('%PDF-demo').toString('base64'),
              mime_type: 'application/pdf',
            },
          },
        ],
      },
    ]);
  });

  it('preserves richer Responses request fields back onto the OpenAI-compatible body', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: [{ type: 'message', role: 'user', content: [{ type: 'input_text', text: 'hello' }] }],
        safety_identifier: 'safe-user-3',
        max_tool_calls: 4,
        prompt_cache_key: 'prompt-key-2',
        prompt_cache_retention: { scope: 'project' },
        stream_options: { include_obfuscation: true },
        background: true,
        text: { format: { type: 'json_object' }, verbosity: 'high' },
        tools: [
          {
            type: 'custom',
            name: 'browser',
            format: { type: 'grammar', syntax: 'lark' },
          },
          {
            type: 'image_generation',
            background: 'transparent',
            partial_images: 2,
            output_format: 'png',
          },
        ],
      },
      'gpt-5',
      true,
    );

    expect(result).toMatchObject({
      model: 'gpt-5',
      stream: true,
      safety_identifier: 'safe-user-3',
      max_tool_calls: 4,
      prompt_cache_key: 'prompt-key-2',
      prompt_cache_retention: { scope: 'project' },
      stream_options: { include_obfuscation: true },
      background: true,
      verbosity: 'high',
      tools: [
        {
          type: 'custom',
          name: 'browser',
          format: { type: 'grammar', syntax: 'lark' },
        },
        {
          type: 'image_generation',
          background: 'transparent',
          partial_images: 2,
          output_format: 'png',
        },
      ],
    });
  });

  it('converts custom tool calls and outputs into OpenAI-compatible tool messages', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: [
          {
            type: 'custom_tool_call',
            id: 'ct_1',
            call_id: 'ct_1',
            name: 'browser',
            input: 'open example.com',
            arguments: '{}',
          },
          {
            type: 'custom_tool_call_output',
            call_id: 'ct_1',
            output: 'done',
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.messages).toEqual([
      {
        role: 'assistant',
        content: '',
        tool_calls: [
          {
            id: 'ct_1',
            type: 'function',
            function: {
              name: 'browser',
              arguments: 'open example.com',
            },
          },
        ],
      },
      {
        role: 'tool',
        tool_call_id: 'ct_1',
        content: 'done',
      },
    ]);
  });

  it('Responses 历史保留工具的空输入、结构化参数和仅有兼容字段的旧调用', () => {
    const input = [
      { type: 'custom_tool_call', call_id: 'empty', name: 'clear', input: '', arguments: 'stale' },
      { type: 'function_call', call_id: 'object', name: 'read', arguments: { page: 1 }, input: 'stale' },
      { type: 'custom_tool_call', call_id: 'custom', name: 'write', arguments: 'legacy' },
      { type: 'function_call', call_id: 'function', name: 'read', input: { page: 2 } },
    ];
    expect(convertResponsesBodyToOpenAiBody({ input }, 'test', false).messages).toMatchObject([{
      role: 'assistant',
      tool_calls: [
        { id: 'empty', function: { arguments: '' } },
        { id: 'object', function: { arguments: '{"page":1}' } },
        { id: 'custom', function: { arguments: 'legacy' } },
        { id: 'function', function: { arguments: '{"page":2}' } },
      ],
    }]);
  });

  it('converts reasoning items back into assistant content instead of dropping them', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: [
          {
            type: 'reasoning',
            id: 'rs_1',
            status: 'completed',
            encrypted_content: 'enc_sig_1',
            summary: [
              { type: 'summary_text', text: 'Think step by step' },
            ],
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.messages).toEqual([
      {
        role: 'assistant',
        content: [
          {
            type: 'text',
            text: 'Think step by step',
          },
        ],
        reasoning_signature: 'enc_sig_1',
      },
    ]);
  });

  it('round-trips mcp item families through OpenAI-compatible fallback using compatibility tool calls', () => {
    const source = {
      model: 'gpt-5',
      input: [
        {
          type: 'mcp_call',
          id: 'mcp_call_1',
          call_id: 'mcp_call_1',
          name: 'read_file',
          server_label: 'filesystem',
          arguments: {
            path: '/tmp/demo.txt',
          },
        },
        {
          type: 'mcp_approval_request',
          id: 'mcp_approval_request_1',
          approval_request_id: 'mcp_approval_request_1',
          name: 'read_file',
          server_label: 'filesystem',
          arguments: {
            path: '/tmp/demo.txt',
          },
        },
        {
          type: 'mcp_approval_response',
          id: 'mcp_approval_response_1',
          approval_request_id: 'mcp_approval_request_1',
          approve: true,
        },
      ],
    };

    const openAiBody = convertResponsesBodyToOpenAiBody(
      source,
      'gpt-5',
      false,
    );

    const messages = protocolRecords(openAiBody.messages);
    expect(messages).toHaveLength(1);
    expect(messages[0]).toMatchObject({
      role: 'assistant',
      content: '',
      tool_calls: [
        { id: 'mcp_call_1', type: 'function' },
        { id: 'mcp_approval_request_1', type: 'function' },
        { id: 'mcp_approval_response_1', type: 'function' },
      ],
    });

    const roundTripped = convertOpenAiBodyToResponsesBody(
      openAiBody,
      'gpt-5',
      false,
    );

    expect(roundTripped.input).toEqual(source.input);
  });

  it('preserves remaining request fields needed for OpenAI-compatible downstream fallback', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: 'hello',
        user: 'user-123',
        include: ['reasoning.encrypted_content'],
        previous_response_id: 'resp_prev',
        truncation: 'auto',
        service_tier: 'priority',
        top_logprobs: 4,
        reasoning: {
          effort: 'high',
          summary: 'auto',
        },
      },
      'gpt-5',
      true,
    );

    expect(result).toMatchObject({
      model: 'gpt-5',
      stream: true,
      user: 'user-123',
      include: ['reasoning.encrypted_content'],
      previous_response_id: 'resp_prev',
      truncation: 'auto',
      service_tier: 'priority',
      top_logprobs: 4,
      reasoning: {
        effort: 'high',
        summary: 'auto',
      },
    });
  });

  it('does not inject default include for generic OpenAI-compatible fallback when reasoning options are present', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: 'hello',
        reasoning: {
          effort: 'high',
        },
      },
      'gpt-5',
      true,
    );

    expect(result.include).toBeUndefined();
  });

  it('adds encrypted reasoning include for OpenAI-compatible fallback when the codex surface default is enabled', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: 'hello',
        reasoning: {
          effort: 'high',
        },
      },
      'gpt-5',
      true,
      { defaultEncryptedReasoningInclude: true },
    );

    expect(result).toMatchObject({
      include: ['reasoning.encrypted_content'],
      reasoning: {
        effort: 'high',
      },
    });
  });

  it('does not inject default include for generic OpenAI-compatible fallback when responses input omits include and reasoning', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: 'hello',
      },
      'gpt-5',
      true,
    );

    expect(result.include).toBeUndefined();
  });

  it('adds encrypted reasoning include for OpenAI-compatible fallback when the codex surface default is enabled even without explicit reasoning config', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: 'hello',
      },
      'gpt-5',
      true,
      { defaultEncryptedReasoningInclude: true },
    );

    expect(result).toMatchObject({
      include: ['reasoning.encrypted_content'],
    });
  });

  it('respects an explicit empty include list for OpenAI-compatible fallback when the codex surface default is enabled', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: 'hello',
        reasoning: {
          effort: 'high',
        },
        include: [],
      },
      'gpt-5',
      true,
      { defaultEncryptedReasoningInclude: true },
    );

    expect(result).toMatchObject({
      include: [],
      reasoning: {
        effort: 'high',
      },
    });
  });

  it('respects an explicit custom include list for OpenAI-compatible fallback when the codex surface default is enabled', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: 'hello',
        reasoning: {
          effort: 'high',
        },
        include: ['message.input_image.image_url'],
      },
      'gpt-5',
      true,
      { defaultEncryptedReasoningInclude: true },
    );

    expect(result).toMatchObject({
      include: ['message.input_image.image_url'],
      reasoning: {
        effort: 'high',
      },
    });
  });

  it('keeps Responses input_file items when converting back to OpenAI-compatible bodies without conflicting file ids', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: [
          {
            type: 'message',
            role: 'user',
            content: [
              { type: 'input_text', text: 'analyze this upload' },
              {
                type: 'input_file',
                file_id: 'file_local_456',
                filename: 'notes.md',
                mime_type: 'text/markdown',
                file_data: 'IyBoZWxsbwo=',
              },
            ],
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.messages).toEqual([
      {
        role: 'user',
        content: [
          { type: 'text', text: 'analyze this upload' },
          {
            type: 'file',
            file: {
              filename: 'notes.md',
              mime_type: 'text/markdown',
              file_data: 'IyBoZWxsbwo=',
            },
          },
        ],
      },
    ]);
  });

  it('keeps Responses input_file file_url items when converting back to OpenAI-compatible bodies', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: [
          {
            type: 'message',
            role: 'user',
            content: [
              { type: 'input_text', text: 'read this remote file' },
              {
                type: 'input_file',
                filename: 'remote.pdf',
                file_url: 'https://example.com/remote.pdf',
              },
            ],
          },
        ],
      },
      'gpt-5',
      false,
    );

    expect(result.messages).toEqual([
      {
        role: 'user',
        content: [
          { type: 'text', text: 'read this remote file' },
          {
            type: 'file',
            file: {
              filename: 'remote.pdf',
              file_url: 'https://example.com/remote.pdf',
            },
          },
        ],
      },
    ]);
  });

  it('keeps richer field parity on compatibility retry bodies when metadata is absent', () => {
    const candidates = buildResponsesCompatibilityBodies({
      model: 'gpt-5',
      input: 'hello',
      stream: true,
      parallel_tool_calls: true,
      include: ['reasoning.encrypted_content'],
      reasoning: {
        effort: 'high',
        summary: 'auto',
      },
      safety_identifier: 'safe-user-9',
      max_tool_calls: 3,
      prompt_cache_key: 'cache-key-9',
      prompt_cache_retention: { scope: 'workspace' },
      background: true,
      top_logprobs: 2,
      previous_response_id: 'resp_prev_9',
      truncation: 'auto',
      service_tier: 'priority',
      text: {
        verbosity: 'high',
      },
    });

    expect(candidates).toContainEqual({
      model: 'gpt-5',
      input: 'hello',
      stream: true,
      parallel_tool_calls: true,
      include: ['reasoning.encrypted_content'],
      reasoning: {
        effort: 'high',
        summary: 'auto',
      },
      safety_identifier: 'safe-user-9',
      max_tool_calls: 3,
      prompt_cache_key: 'cache-key-9',
      prompt_cache_retention: { scope: 'workspace' },
      background: true,
      top_logprobs: 2,
      previous_response_id: 'resp_prev_9',
      truncation: 'auto',
      service_tier: 'priority',
      text: {
        verbosity: 'high',
      },
    });
  });

  it('does not generate extra compatibility bodies for sub2api when responses-only semantics are already present', () => {
    const candidates = buildResponsesCompatibilityBodies({
      model: 'gpt-5',
      input: 'hello',
      stream: true,
      store: false,
      include: ['reasoning.encrypted_content'],
      reasoning: {
        effort: 'high',
      },
      previous_response_id: 'resp_prev_9',
      prompt_cache_key: 'cache-key-9',
      service_tier: 'priority',
      background: true,
    }, {
      sitePlatform: 'sub2api',
    });

    expect(candidates).toEqual([]);
  });

  it('builds a sub2api-safe compatibility header candidate that preserves session and codex passthrough headers', () => {
    const candidates = buildResponsesCompatibilityHeaderCandidates({
      accept: 'text/event-stream',
      authorization: 'Bearer sk-test',
      'content-type': 'application/json',
      'accept-language': 'zh-CN',
      'openai-beta': 'responses-2025-03-11',
      originator: 'codex_cli_rs',
      'user-agent': 'client-ua/1.0',
      session_id: 'session-123',
      conversation_id: 'conversation-123',
      'x-codex-turn-state': 'turn-state',
      'x-codex-turn-metadata': 'turn-metadata',
      'x-stainless-lang': 'typescript',
      version: '0.202.0',
    }, true, {
      sitePlatform: 'sub2api',
    });

    expect(candidates).toContainEqual({
      accept: 'text/event-stream',
      authorization: 'Bearer sk-test',
      'content-type': 'application/json',
      'accept-language': 'zh-CN',
      'openai-beta': 'responses-2025-03-11',
      originator: 'codex_cli_rs',
      'user-agent': 'client-ua/1.0',
      session_id: 'session-123',
      conversation_id: 'conversation-123',
      'x-codex-turn-state': 'turn-state',
      'x-codex-turn-metadata': 'turn-metadata',
    });
    expect(candidates).not.toContainEqual({
      accept: 'text/event-stream',
      authorization: 'Bearer sk-test',
      'content-type': 'application/json',
    });
  });

  it('deduplicates semantically identical sub2api retry bodies even when field order differs', () => {
    const candidates = buildResponsesCompatibilityBodies({
      model: 'gpt-5',
      input: 'hello',
      previous_response_id: 'resp_prev_9',
      include: ['reasoning.encrypted_content'],
      reasoning: {
        effort: 'high',
      },
      prompt_cache_key: 'cache-key-9',
      service_tier: 'priority',
      background: true,
      stream: true,
      store: false,
    }, {
      sitePlatform: 'sub2api',
    });

    expect(candidates).toEqual([]);
  });

  it('preserves tools and tool_choice across all compatibility retry bodies', () => {
    const candidates = buildResponsesCompatibilityBodies({
      model: 'gpt-5',
      input: 'hello',
      stream: true,
      metadata: { user_id: 'user-1' },
      instructions: 'be helpful',
      tools: [{
        type: 'function',
        function: {
          name: 'lookup_weather',
          parameters: {
            type: 'object',
            properties: {
              city: { type: 'string' },
            },
          },
        },
      }],
      tool_choice: {
        type: 'function',
        function: {
          name: 'lookup_weather',
        },
      },
    });

    expect(candidates.length).toBeGreaterThan(0);
    for (const candidate of candidates) {
      expect(candidate.tools).toEqual([{
        type: 'function',
        function: {
          name: 'lookup_weather',
          parameters: {
            type: 'object',
            properties: {
              city: { type: 'string' },
            },
          },
        },
      }]);
      expect(candidate.tool_choice).toEqual({
        type: 'function',
        function: {
          name: 'lookup_weather',
        },
      });
    }
  });

  it('does not retry auth-shaped failures and still retries generic upstream errors through compatibility variants', () => {
    expect(shouldRetryResponsesCompatibility({
      endpoint: 'responses',
      status: 400,
      rawErrText: JSON.stringify({
        error: {
          message: 'invalid_api_key',
          type: 'authentication_error',
        },
      }),
      body: {
        model: 'gpt-5',
        input: 'hello',
      },
    })).toBe(false);

    expect(shouldRetryResponsesCompatibility({
      endpoint: 'responses',
      status: 400,
      rawErrText: JSON.stringify({
        error: {
          message: '',
          type: 'upstream_error',
        },
      }),
      body: {
        model: 'gpt-5',
        input: 'hello',
        metadata: { trace_id: 'req-1' },
      },
    })).toBe(true);
  });

  it('maps native tool choices and strict function tools into OpenAI-compatible fallback bodies', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: 'hello',
        tools: [{
          type: 'function',
          name: 'lookup_weather',
          parameters: {
            type: 'object',
            properties: {
              city: { type: 'string' },
            },
          },
          strict: true,
        }],
        tool_choice: {
          type: 'tool',
          name: 'lookup_weather',
        },
      },
      'gpt-5',
      false,
    );

    expect(result.tools).toEqual([{
      type: 'function',
      function: {
        name: 'lookup_weather',
        parameters: {
          type: 'object',
          properties: {
            city: { type: 'string' },
          },
        },
        strict: true,
      },
    }]);
    expect(result.tool_choice).toEqual({
      type: 'function',
      function: {
        name: 'lookup_weather',
      },
    });
  });

  it('drops blank native function tools and tool choices when converting to OpenAI-compatible fallback bodies', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: 'hello',
        tools: [{
          type: 'function',
          name: '   ',
          parameters: {
            type: 'object',
          },
        }],
        tool_choice: {
          type: 'tool',
          name: '   ',
        },
      },
      'gpt-5',
      false,
    );

    expect(result.tools).toEqual([]);
    expect(result.tool_choice).toBeUndefined();
  });

  it('derives Responses reasoning config from chat-style reasoning request fields', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [{ role: 'user', content: 'hello' }],
        reasoning_effort: 'high',
        reasoning_budget: 2048,
        reasoning_summary: 'detailed',
      },
      'gpt-5',
      false,
    );

    expect(result).toMatchObject({
      model: 'gpt-5',
      reasoning: {
        effort: 'high',
        budget_tokens: 2048,
        summary: 'detailed',
      },
    });
  });

  it('preserves assistant reasoning history when converting OpenAI-compatible bodies to Responses input', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [{
          role: 'assistant',
          content: '',
          reasoning_content: 'plan quietly',
          reasoning_signature: 'sig_1',
          tool_calls: [{
            id: 'call_1',
            type: 'function',
            function: {
              name: 'Glob',
              arguments: '{"pattern":"README*"}',
            },
          }],
        }],
      },
      'gpt-5',
      false,
    );

    expect(result.input).toEqual([
      {
        type: 'reasoning',
        summary: [{
          type: 'summary_text',
          text: 'plan quietly',
        }],
        encrypted_content: 'sig_1',
      },
      {
        type: 'function_call',
        call_id: 'call_1',
        name: 'Glob',
        arguments: '{"pattern":"README*"}',
      },
    ]);
  });

  it('preserves chat-native modalities and audio settings when converting to Responses bodies', () => {
    const result = convertOpenAiBodyToResponsesBody(
      {
        model: 'gpt-5',
        messages: [{ role: 'user', content: 'hello' }],
        metadata: { user_id: 'user-1' },
        modalities: ['text', 'audio'],
        audio: {
          voice: 'alloy',
          format: 'mp3',
        },
      },
      'gpt-5',
      false,
    );

    expect(result).toMatchObject({
      metadata: { user_id: 'user-1' },
      modalities: ['text', 'audio'],
      audio: {
        voice: 'alloy',
        format: 'mp3',
      },
    });
  });

  it('preserves metadata, modalities, and audio when converting Responses bodies back to OpenAI-compatible bodies', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: 'hello',
        metadata: { user_id: 'user-1' },
        modalities: ['text', 'audio'],
        audio: {
          voice: 'alloy',
          format: 'mp3',
        },
      },
      'gpt-5',
      false,
    );

    expect(result).toMatchObject({
      model: 'gpt-5',
      metadata: { user_id: 'user-1' },
      modalities: ['text', 'audio'],
      audio: {
        voice: 'alloy',
        format: 'mp3',
      },
    });
  });

  it('preserves responses metadata when converting back to OpenAI-compatible bodies', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: 'hello',
        metadata: {
          user_id: 'user-1',
        },
      },
      'gpt-5',
      false,
    );

    expect(result).toMatchObject({
      model: 'gpt-5',
      metadata: {
        user_id: 'user-1',
      },
    });
  });

  it('normalizes field parity when converting Responses input back to OpenAI-compatible input', () => {
    const result = convertResponsesBodyToOpenAiBody(
      {
        model: 'gpt-5',
        input: 'hello',
        safety_identifier: '  safe-user-6 ',
        max_tool_calls: '8',
        prompt_cache_key: '  cache-key-4 ',
        prompt_cache_retention: ' 24h ',
        stream_options: { include_obfuscation: 'true' },
        background: 'false',
        text: { verbosity: ' low ' },
        truncation: ' auto ',
        previous_response_id: ' resp_prev_4 ',
        include: [' reasoning.encrypted_content ', ''],
        top_logprobs: '9',
        user: ' user-999 ',
        service_tier: ' default ',
      },
      'gpt-5',
      false,
    );

    expect(result).toMatchObject({
      model: 'gpt-5',
      stream: false,
      safety_identifier: 'safe-user-6',
      max_tool_calls: 8,
      prompt_cache_key: 'cache-key-4',
      prompt_cache_retention: '24h',
      stream_options: { include_obfuscation: true },
      background: false,
      verbosity: 'low',
      truncation: 'auto',
      previous_response_id: 'resp_prev_4',
      include: ['reasoning.encrypted_content'],
      top_logprobs: 9,
      user: 'user-999',
      service_tier: 'default',
    });
  });
});

describe('Responses 请求往返', () => {
  const schema = { type: 'object', properties: { word: { type: 'string' } }, required: ['word'], additionalProperties: false };
  const definition = { name: 'payload', description: 'one word', strict: false, schema };
  it.each([
    { chat: { type: 'json_schema', json_schema: definition }, responses: { type: 'json_schema', ...definition } },
    { chat: { type: 'json_object' }, responses: { type: 'json_object' } },
  ])('保留 $chat.type 和 verbosity，兼容重试也不能丢掉约束或裁剪指示', ({ chat, responses }) => {
    const instructions = '\n  rule\t\n';
    const messages = [{ role: 'system', content: instructions }, { role: 'user', content: 'word' }];
    const body = convertOpenAiBodyToResponsesBody({ messages, response_format: chat, verbosity: 'high' }, 'model', false);
    expect(body.text).toEqual({ format: responses, verbosity: 'high' });
    const legacy = sanitizeResponsesBodyForProxy({ messages, text: { format: responses, verbosity: 'high' } }, 'model', false);
    expect(legacy.text).toEqual(body.text);
    const back = convertResponsesBodyToOpenAiBody({ input: 'word', text: { format: responses, verbosity: 'high' } }, 'model', false);
    expect(back.response_format).toEqual(chat);
    expect(back.verbosity).toBe('high');
    const candidates = buildResponsesCompatibilityBodies({ ...body, metadata: { keep: 1 }, store: false });
    expect(candidates.length).toBeGreaterThan(0);
    for (const candidate of candidates) expect(candidate).toMatchObject({ instructions, text: { format: responses } });
  });

  it('用户图片和工具结果使用各自协议的 URL 和 detail 层级', () => {
    const url = 'https://example.com/pic.png';
    const content = [{ type: 'text', text: ' start ' }, { type: 'image_url', image_url: { url, detail: 'low' } }];
    const output = [{ type: 'input_text', text: ' start ' }, { type: 'input_image', image_url: url, detail: 'low' }];
    const messages = [
      { role: 'user', content },
      { role: 'assistant', content: '', tool_calls: [{ type: 'function', id: 'c', function: { name: 'f', arguments: '{}' } }] },
      { role: 'tool', tool_call_id: 'c', content },
    ];
    const body = convertOpenAiBodyToResponsesBody({ messages }, 'model', false);
    expect(body.input).toMatchObject([{ role: 'user', content: output }, { type: 'function_call' }, { type: 'function_call_output', output }]);
    expect(convertResponsesBodyToOpenAiBody(body, 'model', false).messages).toEqual(messages);
  });

  it('保留字符串和块中的首尾空白，跨块合并系统指示不插入分隔符', () => {
    const text = '\n  code()\t\n';
    const blocks = ['one ', ' two'].map((value) => ({ type: 'input_text', text: value }));
    expect(normalizeResponsesInputForCompatibility(text)).toMatchObject([{ content: [{ text }] }]);
    expect(normalizeResponsesInputForCompatibility([text, { role: 'user', content: blocks }]))
      .toMatchObject([{ content: [{ text }] }, { content: blocks }]);
    const body = convertOpenAiBodyToResponsesBody({ messages: [
      { role: 'system', content: blocks }, { role: 'assistant', content: text },
    ] }, 'model', false);
    expect(body.instructions).toBe('one  two');
    expect(convertResponsesBodyToOpenAiBody(body, 'model', false).messages).toMatchObject([
      { role: 'system', content: 'one  two' }, { role: 'assistant', content: [{ text }] },
    ]);
  });
});

it('错误标记经 Responses 往返后还原为 is_error，普通 JSON 的 error 键不冒充错误状态', () => {
  const image = { type: 'image', source: { type: 'url', url: 'https://example.com/tool.png' } };
  const content = [{ type: 'text', text: ' failed\n' }, image];
  const result = { type: 'tool_result', tool_use_id: 'a', content, is_error: true };
  const empty = { type: 'tool_result', tool_use_id: 'c', content: '', is_error: true };
  const request = anthropicMessagesInbound.parse({
    model: 'model', max_tokens: 32,
    messages: [
      { role: 'assistant', content: ['a', 'b', 'c'].map((id) => ({ type: 'tool_use', id, name: 'read', input: {} })) },
      { role: 'user', content: [result, { type: 'tool_result', tool_use_id: 'b', content: '{"error":true}' }, empty] },
    ],
  }).value!;
  const body = convertOpenAiBodyToResponsesBody(request.parsed.upstreamBody, 'model', false);
  const back = convertOpenAiBodyToAnthropicMessagesBody(convertResponsesBodyToOpenAiBody(body, 'model', false), 'model', false);
  const messages = back.messages as Array<{ content: unknown }>;
  expect(messages[1].content).toEqual([result, { type: 'tool_result', tool_use_id: 'b', content: '{"error":true}' }, empty]);

  // 从客户端收到同样的 JSON 时，标记只是工具返回的文本。
  const wire = JSON.parse(JSON.stringify(body));
  const literal = convertOpenAiBodyToAnthropicMessagesBody(convertResponsesBodyToOpenAiBody(wire, 'model', false), 'model', false);
  const marker = { type: 'text', text: '[tool_result is_error=true]\n' };
  expect((literal.messages as Array<{ content: unknown }>)[1].content).toEqual([
    { type: 'tool_result', tool_use_id: 'a', content: [marker, ...content] },
    { type: 'tool_result', tool_use_id: 'b', content: '{"error":true}' },
    { type: 'tool_result', tool_use_id: 'c', content: [marker] },
  ]);
});
