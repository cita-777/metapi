import { describe, expect, it } from 'vitest';
import { readGeminiFormat, readMessagesFormat, readOpenAiFormat } from './outputFormat.js';

function nested(depth: number) {
  let schema: object = {};
  for (let i = 1; i < depth; i++) schema = { not: schema };
  return schema;
}

describe.each([
  { source: 'Chat', read: (schema: object) => readOpenAiFormat({ type: 'json_schema', json_schema: { name: 'x', schema } }, 'chat') },
  { source: 'Responses', read: (schema: object) => readOpenAiFormat({ type: 'json_schema', name: 'x', schema }, 'responses') },
  { source: 'Messages', read: (schema: object) => readMessagesFormat({ format: { type: 'json_schema', schema } }) },
  { source: 'Gemini JSON', read: (schema: object) => readGeminiFormat({ responseJsonSchema: schema }) },
  { source: 'Gemini', read: (schema: object) => readGeminiFormat({ responseSchema: schema }) },
])('$source 输出约束', ({ read }) => {
  it('根节点计一层，超过 64 层时在复制或递归前拒绝', () => {
    expect(read(nested(64))).toMatchObject({ type: 'json_schema' });
    expect(read(nested(65))).toBeNull();
  });

  it('极深的输入不会导致栈溢出', () => {
    expect(read(nested(12000))).toBeNull();
  });

  it('全树最多一万个节点，包括数组、标量与布尔 schema', () => {
    expect(read({ enum: Array(9998).fill(1) })).toMatchObject({ type: 'json_schema' });
    expect(read({ anyOf: Array(9999).fill(true) })).toBeNull();
  });

  it('不同组合子的子树共用预算，属性名不作为关键字解析', () => {
    const properties = { type: {}, enum: {}, default: {}, anyOf: {}, not: {} };
    const schema = { properties, $defs: { allOf: { oneOf: [{ allOf: [{ not: { anyOf: [{}] } }] }] } } };
    expect(read(schema)).toMatchObject({ schema });
    const group = { enum: Array(3400).fill('word') };
    expect(read({ anyOf: [group], oneOf: [group], $defs: { x: { allOf: [group] } } })).toBeNull();
  });

  it('默认值和示例也受预算约束，内容仍按普通数据保留', () => {
    const data = { type: 'STRING', nullable: true, properties: 42 };
    const schema = { default: data, examples: [data], enum: [data] };
    expect(read(schema)).toMatchObject({ schema });
    expect(read({ examples: [nested(64)] })).toBeNull();
    expect(read({ default: Array(10000).fill(null) })).toBeNull();
  });
});

it('Gemini 可空组合子展开后也遵守相同的预算', () => {
  expect(readGeminiFormat({ responseSchema: { nullable: true, not: nested(63) } })).toBeNull();
});
