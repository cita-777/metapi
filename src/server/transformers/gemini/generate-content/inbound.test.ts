import { describe, expect, it } from 'vitest';
import { geminiGenerateContentTransformer as gemini } from './index.js';

const { normalizeRequest, normalizeCountTokensRequest } = gemini.inbound;
const model = 'gemini-3-pro';
const schema = { type: 'object', properties: { user_id: { type: 'string' }, thinking_budget: { type: 'integer' } } };
const args = { user_id: 'u', thinking_budget: 12 };
const result = { system_instruction: 'data', function_call: { field_name: 'value' } };

describe('Gemini 输出约束', () => {
  const parse = (responseSchema: unknown) => gemini.parseRequest({ model, generationConfig: { responseSchema } });

  it('只把 responseSchema 节点上的整数字符串边界转换成安全整数', () => {
    const responseSchema = {
      type: 'OBJECT', minProperties: '0', maxProperties: '2',
      properties: { Tags: {
        type: 'ARRAY', minItems: '1', maxItems: 10,
        items: { type: 'STRING', minLength: '01', maxLength: '9007199254740991' },
      } },
      example: { minProperties: 'keep', nullable: 'keep' },
    };
    const original = structuredClone(responseSchema);
    expect(parse(responseSchema).value?.outputFormat).toMatchObject({ schema: {
      minProperties: 0, maxProperties: 2,
      properties: { Tags: { minItems: 1, maxItems: 10, items: { minLength: 1, maxLength: Number.MAX_SAFE_INTEGER } } },
      example: original.example,
    } });
    expect(responseSchema).toEqual(original);
  });

  it('可空类型和枚举只增加一次 null，无类型的组合约束也允许 null', () => {
    const properties = {
      tag: { type: 'STRING', enum: ['A'], nullable: true },
      count: { type: ['INTEGER', 'NULL'], enum: [1, null], nullable: true },
      choice: { anyOf: [{ type: 'INTEGER' }, { type: 'STRING' }], nullable: true },
      exclusive: { oneOf: [{ type: 'INTEGER' }, { type: 'NULL' }], nullable: true },
      ref: { $ref: '#/properties/tag', nullable: true },
      flag: { type: 'BOOLEAN', nullable: false },
    };
    expect(parse({ type: 'OBJECT', properties }).value?.outputFormat).toEqual({
      type: 'json_schema', name: 'response', schema: { type: 'object', properties: {
        tag: { type: ['string', 'null'], enum: ['A', null] },
        count: { type: ['integer', 'null'], enum: [1, null] },
        choice: { anyOf: [{ type: 'integer' }, { type: 'string' }, { type: 'null' }] },
        exclusive: { anyOf: [{ oneOf: [{ type: 'integer' }, { type: 'null' }] }, { type: 'null' }] },
        ref: { anyOf: [{ $ref: '#/properties/tag' }, { type: 'null' }] },
        flag: { type: 'boolean' },
      } },
    });
  });

  it.each([
    { minItems: '1.5' }, { maxLength: '-1' }, { minLength: ' 1' }, { maxItems: '9007199254740993' },
    { maxItems: 9007199254740992 }, { minProperties: -1 }, { maxProperties: 1.5 }, { minItems: null },
    { nullable: 'true' }, { type: [], nullable: true }, { enum: 'A' },
    { anyOf: [{ type: 'FOO' }] }, { oneOf: {} }, { allOf: [null] }, { prefixItems: 'a' },
    { $defs: { item: { type: 'FOO' } } }, { defs: [] }, { definitions: { item: 1 } },
    { patternProperties: { '^x': { enum: 0 } } }, { dependentSchemas: 'a' },
    { not: 'a' }, { contains: [] }, { if: null }, { then: 1 }, { else: { type: 'FOO' } }, { propertyNames: [] },
  ])('拒绝无法转换的嵌套约束 %j', (child) => {
    expect(parse({ type: 'ARRAY', items: child }).error?.statusCode).toBe(400);
  });

  it.each([{ responseSchema: 'x' }, { responseSchema: null }, { responseSchema: [] }])('原生通道也拒绝非对象 responseSchema %j', (generationConfig) => {
    expect(gemini.inbound.validateOutputFormat({ generationConfig }, true)?.statusCode).toBe(400);
  });
});

describe('Gemini 请求字段写法', () => {
  it('只转换 responseSchema 中的类型枚举，保留属性名、示例值及原生请求', () => {
    const responseSchema = {
      type: 'OBJECT',
      properties: {
        Tags: { type: 'ARRAY', items: { type: 'STRING', enum: ['OBJECT', 'ARRAY'] } },
        type: { type: ['INTEGER', 'NULL'] },
        value: { anyOf: [{ type: 'NUMBER' }, { type: 'boolean' }] },
      },
      additionalProperties: { type: 'BOOLEAN' },
      example: { type: 'STRING' }, required: ['Tags'],
    };
    const original = structuredClone(responseSchema);
    const body = { model, generation_config: { response_mime_type: 'application/json', response_schema: responseSchema } };
    const expected = {
      type: 'object',
      properties: {
        Tags: { type: 'array', items: { type: 'string', enum: ['OBJECT', 'ARRAY'] } },
        type: { type: ['integer', 'null'] },
        value: { anyOf: [{ type: 'number' }, { type: 'boolean' }] },
      },
      additionalProperties: { type: 'boolean' },
      example: { type: 'STRING' }, required: ['Tags'],
    };
    expect(gemini.parseRequest(body).value?.outputFormat).toEqual({ type: 'json_schema', name: 'response', schema: expected });
    expect(gemini.compatibility.buildOpenAiBodyFromGeminiRequest({ body, modelName: model, stream: false }))
      .toMatchObject({ response_format: { json_schema: { schema: expected } } });
    expect(responseSchema).toEqual(original);
    expect(normalizeRequest(body)).toEqual(body);
    expect(gemini.parseRequest({ model, generationConfig: { responseJsonSchema: original } }).error?.statusCode).toBe(400);
  });

  it('原生请求保留每个工具对象，元数据只提取已知工具', () => {
    const tools = [
      { google_search: {} }, { function_declarations: [{ name: 'f' }] },
      { googleSearch: {} }, { enterpriseWebSearch: {} }, {},
      { googleMaps: {}, custom_search: {} },
    ];
    const normalized = normalizeRequest({ tools });
    expect(normalized.tools).toEqual(tools);
    expect(gemini.outbound.extractTransformerMetadata({}, normalized).passthrough?.tools).toEqual([
      { googleSearch: {} }, { functionDeclarations: [{ name: 'f' }] }, { googleSearch: {} }, { googleMaps: {} },
    ]);
  });

  it('保留原本完整转发的生成配置，混合已知配置时仍按名单选择', () => {
    for (const generationConfig of [{ custom_option: 1 }, { responseJsonSchema: schema, custom_option: 2 }]) {
      expect(normalizeRequest({ generationConfig, custom_option: true })).toEqual({ generationConfig });
    }
    expect(normalizeRequest({ generationConfig: { topP: 0, top_k: 3, custom_option: 1 } }))
      .toEqual({ generationConfig: { topP: 0, top_k: 3 } });
  });

  it('命中原有名单时也保留同一对象中其他公开字段的下划线写法', () => {
    const body = {
      service_tier: 'standard', continuation_token: 'YWJj', cache_control: { mode: 'OFF' },
      generation_config: {
        temperature: 0, response_json_schema: schema, response_mime_type: 'application/json',
        media_resolution: 'MEDIA_RESOLUTION_HIGH', speech_config: { language_code: 'zh-CN' },
        thinking_config: { thinking_level: 'XHIGH', include_thoughts: false },
      },
      tools: [{
        codeExecution: {}, google_search: {}, google_search_retrieval: {}, google_maps: {},
        function_declarations: [{ name: 'f' }], url_context: {}, file_search: {}, computer_use: {}, mcp_servers: [],
      }],
    };
    const normalized = normalizeRequest({ ...body, request_id: 'drop', frequency_penalty: 1 });
    expect(normalized).toEqual(body);
    expect(gemini.outbound.extractTransformerMetadata({}, normalized).passthrough).toMatchObject({
      responseJsonSchema: schema, responseMimeType: 'application/json', mediaResolution: 'MEDIA_RESOLUTION_HIGH',
      thinkingConfig: { thinkingLevel: 'XHIGH', includeThoughts: false },
    });
  });

  it('同一字段优先小驼峰，显式零值、false 和嵌套对象不被重复发送', () => {
    const body = {
      system_instruction: { parts: [{ text: 'ignored' }] }, systemInstruction: { parts: [{ text: 'kept' }] },
      generationConfig: {
        top_p: 1, topP: 0, thinking_config: { thinking_level: 'XHIGH' },
        thinkingConfig: { thinking_budget: -1, thinkingBudget: 0, includeThoughts: false, include_thoughts: true },
      },
      generation_config: { max_output_tokens: 3 },
      tools: [{ google_search: { duplicate: true }, googleSearch: {}, function_declarations: [{ name: 'f' }], extra: 1 }],
      tool_config: { function_calling_config: { mode: 'NONE' }, functionCallingConfig: { mode: 'ANY' } },
    };
    const original = structuredClone(body);
    expect(normalizeRequest(body)).toEqual({
      systemInstruction: body.systemInstruction,
      generationConfig: { topP: 0, thinkingConfig: { thinkingBudget: 0, includeThoughts: false } },
      tools: [{ googleSearch: {}, function_declarations: [{ name: 'f' }] }],
      tool_config: { functionCallingConfig: { mode: 'ANY' } },
    });
    expect(body).toEqual(original);
  });

  it.each([{ thinking_budget: -1 }, { thinking_level: 'MINIMAL' }, { thinking_level: 'XHIGH' }])(
    '原生显式思考参数优先于派生配置 %j', (setting) => {
      const generation_config = { thinking_config: { ...setting, include_thoughts: false } };
      expect(normalizeRequest({ generation_config, reasoning_effort: 'high' }, model)).toEqual({ generation_config });
    },
  );

  it('派生等级时不重复添加下划线写法的思考开关', () => {
    const generation_config = { thinkingConfig: { include_thoughts: false } };
    expect(normalizeRequest({ generation_config, reasoning_effort: 'high' }, model)).toEqual({
      generation_config: { thinkingConfig: { include_thoughts: false, thinkingLevel: 'high' } },
    });
  });

  it('计数的直接内容和嵌套输入都识别两种写法，同时给出两种外层时优先小驼峰', () => {
    const contents = [{ role: 'user', parts: [{ inline_data: { mime_type: 'image/png', data: 'AA==' } }] }];
    const inner = { contents, model: 'models/alias', generation_config: { top_p: 0.5 } };
    const mapped = { ...inner, model: 'models/' + model };
    expect(normalizeCountTokensRequest({ contents }, model, false)).toEqual({ contents });
    expect(normalizeCountTokensRequest({ generate_content_request: inner }, model, false))
      .toEqual({ generate_content_request: mapped });
    expect(normalizeCountTokensRequest({ generate_content_request: { model: 'alias' } }, 'models/' + model, false))
      .toEqual({ generate_content_request: { model } });
    expect(normalizeCountTokensRequest({ generate_content_request: inner }, model, true)).toEqual(mapped);
    expect(normalizeCountTokensRequest({ generateContentRequest: inner, generate_content_request: {} }, model, false))
      .toEqual({ generateContentRequest: mapped });
  });

  it('兼容转换保留系统提示词、生成参数和函数历史，只识别协议字段，不改写用户键名', () => {
    const snake = {
      model, system_instruction: { parts: [{ text: 'system' }] },
      generation_config: { top_p: 0.25, max_output_tokens: 64, stop_sequences: ['end'], thinking_config: { thinking_level: 'MINIMAL' } },
      tools: [{ function_declarations: [{ name: 'f', parameters_json_schema: schema }] }],
      tool_config: { function_calling_config: { mode: 'ANY' } },
      contents: [
        { role: 'user', parts: [{ inline_data: { mime_type: 'image/png', data: 'AA==' } }] },
        { role: 'model', parts: [{ function_call: { name: 'f', args } }] },
        { role: 'user', parts: [{ function_response: { name: 'f', response: result } }] },
      ],
    };
    const camel = {
      model, systemInstruction: snake.system_instruction,
      generationConfig: { topP: 0.25, maxOutputTokens: 64, stopSequences: ['end'], thinkingConfig: { thinkingLevel: 'MINIMAL' } },
      tools: [{ functionDeclarations: [{ name: 'f', parametersJsonSchema: schema }] }],
      toolConfig: { functionCallingConfig: { mode: 'ANY' } },
      contents: [
        { role: 'user', parts: [{ inlineData: { mimeType: 'image/png', data: 'AA==' } }] },
        { role: 'model', parts: [{ functionCall: { name: 'f', args } }] },
        { role: 'user', parts: [{ functionResponse: { name: 'f', response: result } }] },
      ],
    };
    const convert = (body: Record<string, unknown>) =>
      gemini.compatibility.buildOpenAiBodyFromGeminiRequest({ body, modelName: model, stream: false });
    expect(normalizeRequest(snake)).toEqual(snake);
    expect(convert(snake)).toEqual(convert(camel));
    expect(convert(normalizeRequest(snake, model, 'compatible'))).toMatchObject({
      messages: [
        { role: 'system', content: 'system' },
        { role: 'user', content: [{ type: 'image_url' }] },
        { role: 'assistant', tool_calls: [{ id: 'call_0', function: { name: 'f', arguments: JSON.stringify(args) } }] },
        { role: 'tool', tool_call_id: 'call_0', content: JSON.stringify(result) },
      ],
      max_tokens: 64, top_p: 0.25, stop: ['end'], reasoning_effort: 'low', tool_choice: 'required',
      tools: [{ function: { name: 'f', parameters: schema } }],
    });
    expect(gemini.parseRequest(snake)).toEqual(gemini.parseRequest(camel));
  });
});
