import { clientRequest } from '../clients/index.mjs';
import { describe, expect, it } from 'vitest';
import {
  assertReplayComplete, checkCassette, createReplay, createSseCollector, credentialValues, findLeaks,
  parseCassette, queryObject, redactExchanges, renderSseFrame, requestKey, serializeCassette, textPlaceholder,
} from './cassette.mjs';

// 合成密钥在运行时拼出，源码里不出现完整的凭据形状。
const KEY = ['synthetic', 'Kq7Vx2Mp9Lw4Rt8Y', 'z3'].join('-');
const fragments = (value: string) => Array.from({ length: value.length - 7 }, (_, index) => value.slice(index, index + 8));

/** 报告里既不能有完整密钥，也不能有任何 8 字符片段。 */
function expectNoOriginal(report: unknown, ...values: string[]) {
  const text = JSON.stringify(report);
  for (const value of values) {
    expect(text).not.toContain(value);
    for (const fragment of fragments(value)) expect(text).not.toContain(fragment);
  }
}

type Json = Record<string, unknown>;
const chunk = (content: string, extra: Json = {}) => ({
  id: 'chatcmpl-AbC123xyz', object: 'chat.completion.chunk', model: 'cassette-chat',
  choices: [{ index: 0, delta: { content }, finish_reason: null }], ...extra,
});

function exchange({ request = {}, response = {} }: { request?: Json; response?: Json } = {}) {
  return {
    request: {
      method: 'POST', path: '/v1/chat/completions', query: {},
      headers: { 'content-type': 'application/json', authorization: `Bearer ${KEY}` },
      body: clientRequest('chatStream', 'cassette-chat').body,
      ...request,
    },
    response: {
      status: 200, headers: { 'content-type': 'text/event-stream' },
      stream: [{ t: 0, data: chunk('ok') }, { t: 3, data: '[DONE]' }],
      ...response,
    },
  };
}

describe('redactExchanges', () => {
  it('keeps only whitelisted headers and blanks secret query parameters', () => {
    const [redacted] = redactExchanges([exchange({
      request: {
        headers: {
          Authorization: `Bearer ${KEY}`, 'x-api-key': KEY, 'x-goog-api-key': KEY, cookie: `session=${KEY}`,
          'user-agent': 'synthetic', 'Content-Type': 'application/json', 'anthropic-version': '2023-06-01',
        },
        query: { key: KEY, api_key: KEY, alt: 'sse' },
      },
      response: { headers: { 'content-type': 'text/event-stream', 'set-cookie': KEY, 'retry-after': '3', 'x-request-id': 'req_1' } },
    })]);
    expect(redacted.request.headers).toEqual({ 'anthropic-version': '2023-06-01', 'content-type': 'application/json' });
    expect(redacted.request.query).toEqual({ alt: 'sse', api_key: '[REDACTED]', key: '[REDACTED]' });
    expect(redacted.response.headers).toEqual({ 'content-type': 'text/event-stream', 'retry-after': '3' });
    expect(checkCassette([redacted], { secrets: [KEY] })).toEqual([]);
  });

  it('replaces free text with length placeholders and keeps enum fields', () => {
    expect([0, 1, 8, 9, 1000].map(textPlaceholder)).toEqual([
      '', '[REDACTED:len<=8]', '[REDACTED:len<=8]', '[REDACTED:len<=16]', '[REDACTED:len<=1024]',
    ]);
    const [redacted] = redactExchanges([exchange({
      request: {
        body: {
          model: 'cassette-chat', stream: true, max_tokens: 16, temperature: 0, user: 'someone',
          api_key: KEY, metadata: { user_id: 'person@example.com' },
          messages: [
            { role: 'system', content: 'x'.repeat(20) },
            { role: 'user', content: [{ type: 'text', text: `Hello there ${KEY}` }] },
          ],
          tools: [{
            type: 'function',
            function: { name: 'lookup', description: 'Find a thing', parameters: { type: 'object', properties: { q: { type: 'string' } } } },
          }],
        },
      },
    })]);
    expect(redacted.request.body).toEqual({
      model: 'cassette-chat', stream: true, max_tokens: 16, temperature: 0, user: '[REDACTED:len<=8]',
      api_key: '[REDACTED:secret]', metadata: { user_id: 'cassette1' },
      messages: [
        { role: 'system', content: '[REDACTED:len<=32]' },
        { role: 'user', content: [{ type: 'text', text: '[REDACTED:len<=64]' }] },
      ],
      tools: [{
        type: 'function',
        function: {
          name: '[REDACTED:len<=8]', description: '[REDACTED:len<=16]',
          parameters: { type: 'object', properties: { q: { type: 'string' } } },
        },
      }],
    });
  });

  it('maps unique ids to stable placeholders shared by requests and responses', () => {
    const toolCall = { id: 'call_Q1w2E3r4', type: 'function', function: { name: 'lookup', arguments: '{}' } };
    const redacted = redactExchanges([
      exchange({
        response: {
          stream: [
            { t: 0, id: 'evt-0001', data: chunk('', { system_fingerprint: 'fp_77aa', choices: [{ index: 0, delta: { tool_calls: [toolCall] } }] }) },
            { t: 1, data: chunk('done') },
          ],
        },
      }),
      exchange({
        request: {
          path: '/v1/responses/resp_68ab12cd34',
          body: {
            model: 'cassette-chat',
            messages: [{ role: 'assistant', tool_calls: [toolCall] }, { role: 'tool', tool_call_id: 'call_Q1w2E3r4', content: 'sunny' }],
          },
        },
        response: { stream: undefined, body: { id: 'chatcmpl-Zz9988', previous_response_id: 'resp_68ab12cd34' } },
      }),
      exchange({ request: { path: '/v1/messages/count_tokens' } }),
    ]);
    const [first, second, third] = redacted;
    expect(first.response.stream[0]).toMatchObject({
      id: 'evt-cassette1',
      // 按遍历顺序编号：choices 里的工具调用先于追加在后面的 system_fingerprint。
      data: { id: 'chatcmpl-cassette2', choices: [{ delta: { tool_calls: [{ id: 'call_cassette3' }] } }], system_fingerprint: 'fp_cassette4' },
    });
    expect(first.response.stream[1].data.id).toBe('chatcmpl-cassette2');
    expect(second.request.path).toBe('/v1/responses/resp_cassette5');
    expect(second.request.body.messages).toMatchObject([
      { tool_calls: [{ id: 'call_cassette3', function: { name: '[REDACTED:len<=8]' } }] },
      { tool_call_id: 'call_cassette3', content: '[REDACTED:len<=8]' },
    ]);
    expect(second.response.body).toEqual({ id: 'chatcmpl-cassette6', previous_response_id: 'resp_cassette5' });
    expect(third.request.path).toBe('/v1/messages/count_tokens');
    expect(redacted.map(({ seq }) => seq)).toEqual([0, 1, 2]);
  });

  it('removes account details, echoed prompts and opaque signatures from responses', () => {
    const email = ['ops', 'example.com'].join('@');
    const [redacted] = redactExchanges([exchange({
      response: {
        stream: undefined,
        body: {
          id: 'resp_1a2b3c4d', instructions: 'Be terse', metadata: { trace: 'abc' }, user: 'u-1', organization: 'acme',
          output: [
            { type: 'reasoning', encrypted_content: 'gAAAAopaque' },
            { type: 'thinking', thinking: 'hm', signature: 'EqQBopaque' },
            { type: 'redacted_thinking', data: 'blob' },
            { type: 'message', content: [{ type: 'output_text', text: `Mail ${email} or org-AbCdEf123456, not org-settings` }] },
          ],
          candidates: [{ content: { parts: [{ text: 'hi', thoughtSignature: 'c2lnbmF0dXJl' }] } }],
        },
      },
    })]);
    expect(redacted.response.body).toEqual({
      id: 'resp_cassette1', instructions: '[REDACTED:len<=8]', metadata: { trace: '[REDACTED:len<=8]' },
      user: '[REDACTED:account]', organization: '[REDACTED:account]',
      output: [
        { type: 'reasoning', encrypted_content: '[REDACTED:opaque]' },
        { type: 'thinking', thinking: 'hm', signature: '[REDACTED:opaque]' },
        { type: 'redacted_thinking', data: '[REDACTED:opaque]' },
        { type: 'message', content: [{ type: 'output_text', text: 'Mail [REDACTED:email] or org-[REDACTED], not org-settings' }] },
      ],
      candidates: [{ content: { parts: [{ text: 'hi', thoughtSignature: '[REDACTED:opaque]' }] } }],
    });
  });

  it('is a fixed point so a written cassette re-redacts to itself', () => {
    const once = redactExchanges([exchange(), exchange({ response: { stream: undefined, status: 429, body: { error: { message: 'slow down' } } } })]);
    expect(redactExchanges(once)).toEqual(once);
    expect(serializeCassette(redactExchanges(once))).toBe(serializeCassette(once));
  });
});

describe('leak checks', () => {
  const split = (value: string) => [value.slice(0, 15), value.slice(15)];
  const cases: Array<[string, ReturnType<typeof exchange>, string, string]> = [
    ['a whitelisted header', exchange({ request: { headers: { 'openai-beta': KEY } } }), 'secret:exact', '$[0].request.headers["openai-beta"]'],
    ['a non-secret query parameter', exchange({ request: { query: { alt: KEY } } }), 'secret:exact', '$[0].request.query.alt'],
    ['a kept body field', exchange({ request: { body: { model: KEY, messages: [] } } }), 'secret:exact', '$[0].request.body.model'],
    ['an SSE chunk', exchange({ response: { stream: [{ t: 0, data: chunk(`here: ${KEY}`) }] } }), 'secret:exact', '$[0].response.stream[0].data.choices[0].delta.content'],
    ['a truncated key', exchange({ response: { stream: [{ t: 0, data: chunk(KEY.slice(0, 12)) }] } }), 'secret:fragment', '$[0].response.stream[0].data.choices[0].delta.content'],
    ['a key cut from the middle', exchange({ response: { stream: undefined, body: { error: { message: `bad key ...${KEY.slice(7, 17)}...` } } } }), 'secret:fragment', '$[0].response.body.error.message'],
    ['a key glued to other text', exchange({ response: { stream: undefined, body: { note: `x${KEY}${KEY.slice(0, 4)}y` } } }), 'secret:exact', '$[0].response.body.note'],
    ['a key split across SSE chunks', exchange({ response: { stream: split(KEY).map((part, t) => ({ t, data: chunk(part) })) } }), 'secret:fragment', '$[0].response.stream[1].data.choices[0].delta.content'],
    ['a base64-encoded key', exchange({ response: { stream: undefined, body: { auth: `Basic ${Buffer.from(`user:${KEY}`).toString('base64')}` } } }), 'secret:base64', '$[0].response.body.auth'],
    ['an object key', exchange({ response: { stream: undefined, body: { [KEY]: 1 } } }), 'secret:exact', '$[0].response.body[<key>]'],
  ];

  it.each(cases)('fails closed when the key survives in %s', (_name, sample, rule, path) => {
    const redacted = redactExchanges([sample]);
    const findings = checkCassette(redacted, { secrets: [KEY] });
    expect(findings).toContainEqual({ rule, path });
    expectNoOriginal(findings, KEY);
  });

  it('flags generic credential shapes without echoing them', () => {
    const shapes: Array<[string, string]> = [
      ['pattern:openai-key', 'sk-' + 'proj' + 'A1b2'.repeat(6)],
      ['pattern:google-key', 'AI' + 'za' + 'Sy' + 'B'.repeat(33)],
      ['pattern:bearer', 'Bearer ' + 'abc123'.repeat(3)],
      ['pattern:email', 'ops' + '@' + 'example.com'],
      ['pattern:private-key', '-----BEGIN ' + 'RSA PRIVATE KEY-----'],
      ['pattern:github-token', 'gh' + 'p_' + 'a1B2'.repeat(9)],
      ['pattern:slack-token', 'xo' + 'xb-' + '1234567890-abc'],
      ['pattern:aws-key', 'AK' + 'IA' + 'ABCDEFGH23456789'],
      ['pattern:jwt', 'ey' + 'JhbGciOiJIUzI1NiJ9' + '.' + 'eyJzdWIiOiIxMjMifQ' + '.sig'],
      ['pattern:long-random', 'Zq8' + 'xY3'.repeat(11)],
      ['pattern:long-random', 'a1b2c3d4'.repeat(5)],
    ];
    for (const [rule, value] of shapes) {
      const findings = findLeaks({ content: `before ${value} after` });
      expect(findings.map((finding: { rule: string }) => finding.rule), rule).toContain(rule);
      expect(JSON.stringify(findings)).not.toContain(value);
    }
    expect(findLeaks({
      text: 'ok cassette-chat', id: 'chatcmpl-cassette12', created: '2026-12-17T08:00:00Z',
      model: 'claude-3-5-sonnet-20241022', placeholder: '[REDACTED:len<=1024]', risk: 'task-management',
    })).toEqual([]);
  });

  it('also scans the exact text that would be written', () => {
    const cassette = redactExchanges([exchange()]);
    expect(checkCassette(cassette, { secrets: [KEY] })).toEqual([]);
    const text = serializeCassette(cassette).replace('cassette-chat', KEY);
    expect(checkCassette(cassette, { secrets: [KEY], text })).toEqual([{ rule: 'secret:exact', path: '$' }]);
  });

  it('collects every credential the client sent so the scan covers it', () => {
    const query = new URLSearchParams({ key: 'query-credential-1', alt: 'sse' });
    expect(credentialValues({
      authorization: 'Bearer client-credential-1', 'x-api-key': ' header-credential-1 ',
      'x-goog-api-key': 'short', 'content-type': 'application/json',
    }, query)).toEqual(['client-credential-1', 'header-credential-1', 'query-credential-1']);
    expect(queryObject(new URLSearchParams('a=1&b=2&a=3'))).toEqual({ a: ['1', '3'], b: '2' });
  });
});

describe('SSE framing', () => {
  const source = [
    ': keep-alive\r\n\r\n',
    'event: message_start\r\nid: 7\r\nretry: 1500\r\ndata: {"type":"message_start"}\r\n\r\n',
    'data: first line\r\ndata: second line\r\n\r\n',
    'data: "quoted"\r\n\r\n',
    'data: [DONE]\r\n\r\n',
    'data: {"tail":true}',
  ].join('');
  const expected = [
    { comment: ' keep-alive' },
    { event: 'message_start', id: '7', retry: '1500', data: { type: 'message_start' } },
    { data: 'first line\nsecond line' },
    { data: '"quoted"' },
    { data: '[DONE]' },
    { data: { tail: true }, unterminated: true },
  ];

  it.each([1, 2, 3, 7, 64])('reassembles frames from %i-character chunks', (size) => {
    const collector = createSseCollector();
    for (let index = 0; index < source.length; index += size) collector.push(source.slice(index, index + size), index);
    const frames = collector.finish(source.length);
    expect(frames.map(({ t: _t, ...frame }: { t: number }) => frame)).toEqual(expected);
    // 时间取补全该事件的那个分片的到达时间。
    expect(frames[0].t).toBe(Math.floor((source.indexOf('\r\n\r\n') + 3) / size) * size);
    expect(frames.at(-1).t).toBe(source.length);
  });

  it('renders frames that parse back to the same events', () => {
    const collector = createSseCollector();
    collector.push(expected.map((frame) => renderSseFrame({ t: 0, ...frame })).join(''), 0);
    expect(collector.finish(0).map(({ t: _t, ...frame }: { t: number }) => frame)).toEqual(expected);
    expect(renderSseFrame({ t: 0, event: 'ping', data: { a: 1 } })).toBe('event: ping\ndata: {"a":1}\n\n');
  });
});

describe('cassette files', () => {
  it('round-trips JSONL and rejects malformed lines by number only', () => {
    const cassette = redactExchanges([exchange(), exchange()]);
    expect(parseCassette(serializeCassette(cassette))).toEqual(cassette);
    expect(() => parseCassette(`{"v":1,"seq":0,"note":"${KEY}`)).toThrow(/^cassette line 1 is not valid JSON$/);
    expect(() => parseCassette(serializeCassette([{ ...cassette[1], seq: 1 }]))).toThrow(/line 1 .*seq=0/);
    const both = { ...cassette[0], response: { ...cassette[0].response, body: {} } };
    expect(() => parseCassette(serializeCassette([both]))).toThrow(/exactly one of body or stream/);
  });
});

describe('requestKey', () => {
  it('describes each protocol by endpoint, model, stream mode and conversation shape', () => {
    expect(requestKey({
      method: 'post', path: '/v1/chat/completions', query: {},
      body: { model: 'm', stream: true, messages: [{ role: 'system' }, { role: 'user' }], tools: [{}, {}] },
    })).toEqual({ method: 'POST', path: '/v1/chat/completions', query: {}, model: 'm', stream: true, roles: ['system', 'user'], tools: 2 });
    expect(requestKey({ method: 'POST', path: '/v1/responses', query: {}, body: { model: 'm', input: 'hi', instructions: 'x' } }))
      .toMatchObject({ stream: false, roles: ['system', 'user'] });
    expect(requestKey({
      method: 'POST', path: '/v1/responses', query: {},
      body: { model: 'm', input: [{ role: 'user' }, { type: 'function_call_output' }] },
    })).toMatchObject({ roles: ['user', 'function_call_output'] });
    expect(requestKey({
      method: 'POST', path: '/v1/messages', query: { beta: 'true' },
      body: { model: 'm', stream: true, system: 'x', messages: [{ role: 'user' }, { role: 'assistant' }, { role: 'user' }] },
    })).toMatchObject({ query: { beta: 'true' }, roles: ['system', 'user', 'assistant', 'user'] });
    expect(requestKey({
      method: 'POST', path: '/v1beta/models/gemini-x:streamGenerateContent', query: { key: KEY, alt: 'sse' },
      body: { systemInstruction: { parts: [] }, contents: [{ parts: [] }, { role: 'model' }], tools: [{ functionDeclarations: [{}, {}] }, { googleSearch: {} }] },
    })).toEqual({
      method: 'POST', path: '/v1beta/models/gemini-x:streamGenerateContent', query: { alt: 'sse' },
      model: 'gemini-x', stream: true, roles: ['system', 'user', 'model'], tools: 3,
    });
  });

  it('gives the same key before and after redaction', () => {
    const samples = [
      exchange(),
      exchange({ request: { path: '/v1beta/models/gemini-x:generateContent', query: { key: KEY }, body: { contents: [{ role: 'user', parts: [{ text: 'hey' }] }] } } }),
      exchange({ request: { path: '/v1/responses', body: { model: 'm', input: 'free text', instructions: 'be brief', stream: true } } }),
    ];
    const redacted = redactExchanges(samples);
    samples.forEach((sample, index) => expect(requestKey(redacted[index].request)).toEqual(requestKey(sample.request)));
  });
});

describe('createReplay', () => {
  const cassette = redactExchanges([
    exchange(),
    exchange({ request: { body: { model: 'cassette-chat', stream: false, messages: [{ role: 'user', content: 'again' }] } } }),
  ]);
  const live = (stream: boolean, model = 'cassette-chat') => ({
    method: 'POST', path: '/v1/chat/completions', query: {}, body: { model, stream, messages: [{ role: 'user', content: 'other text' }] },
  });

  it('serves exchanges in order and reports a complete replay', () => {
    const replay = createReplay(cassette);
    expect(replay.take(live(true))?.seq).toBe(0);
    expect(replay.take(live(false))?.seq).toBe(1);
    expect(replay.report()).toEqual({ unmatched: [], unconsumed: [] });
    expect(() => assertReplayComplete(replay.report())).not.toThrow();
  });

  it('reports unmatched requests without consuming and lists what was never requested', () => {
    const replay = createReplay(cassette);
    expect(replay.take(live(false))).toBeUndefined();
    expect(replay.take(live(true), 'missing-token')).toBeUndefined();
    expect(replay.take(live(true))?.seq).toBe(0);
    expect(replay.take(live(false, 'other-model'))).toBeUndefined();
    const report = replay.report();
    expect(report.unmatched).toEqual([
      { request: requestKey(live(false)), expected: { seq: 0, request: requestKey(cassette[0].request) } },
      { reason: 'missing-token', request: requestKey(live(true)), expected: { seq: 0, request: requestKey(cassette[0].request) } },
      { request: requestKey(live(false, 'other-model')), expected: { seq: 1, request: requestKey(cassette[1].request) } },
    ]);
    expect(report.unconsumed).toEqual([{ seq: 1, request: requestKey(cassette[1].request) }]);
    expect(() => assertReplayComplete(report)).toThrow(/3 unmatched request\(s\), 1 unconsumed exchange\(s\)/);
    const extra = createReplay(cassette.slice(0, 1));
    extra.take(live(true));
    extra.take(live(true));
    expect(() => assertReplayComplete(extra.report())).toThrow(/1 unmatched request\(s\), 0 unconsumed/);
  });
});
