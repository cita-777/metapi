import { cloneJsonValue, isRecord } from '../../shared/values.js';
import type { CanonicalOutputFormat } from './types.js';

const JSON_TYPES = new Set(['string', 'number', 'integer', 'boolean', 'object', 'array', 'null']);
const GEMINI_TYPES = new Map([...JSON_TYPES].map((type) => [type.toUpperCase(), type]));

function normalizeGeminiSchema(value: unknown) {
  const schema = cloneJsonValue(value);
  const normalizeType = (type: unknown) => typeof type === 'string' ? GEMINI_TYPES.get(type) ?? type : type;
  // 只进入子 schema。属性名、示例和默认值里的 type 都可能是用户数据。
  function visit(node: unknown) {
    if (!isRecord(node)) return;
    if (node.type !== undefined) {
      node.type = Array.isArray(node.type) ? node.type.map(normalizeType) : normalizeType(node.type);
    }
    for (const map of [
      node.properties, node.patternProperties, node.defs, node.$defs, node.definitions, node.dependentSchemas,
    ]) {
      if (isRecord(map)) Object.values(map).forEach(visit);
    }
    for (const list of [node.anyOf, node.oneOf, node.allOf, node.prefixItems]) {
      if (Array.isArray(list)) list.forEach(visit);
    }
    for (const child of [
      node.items, node.additionalProperties, node.contains, node.not, node.if, node.then, node.else, node.propertyNames,
    ]) visit(child);
  }
  visit(schema);
  return schema;
}

function validSchemaShape(schema: Record<string, unknown>): boolean {
  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.length || !types.every((type) => typeof type === 'string' && JSON_TYPES.has(type))) return false;
  }
  if (schema.required !== undefined && (!Array.isArray(schema.required)
    || !schema.required.every((key) => typeof key === 'string'))) return false;
  const validChild = (value: unknown) => typeof value === 'boolean' || (isRecord(value) && validSchemaShape(value));
  if (schema.properties !== undefined && (!isRecord(schema.properties)
    || !Object.values(schema.properties).every(validChild))) return false;
  if (schema.items !== undefined && !validChild(schema.items)) return false;
  return schema.additionalProperties === undefined || validChild(schema.additionalProperties);
}

// undefined 表示未声明，null 表示声明了无法投射的格式。后者不能降级成无约束生成。
function schemaFormat(fields: Record<string, unknown>): CanonicalOutputFormat | null {
  const { name, schema, description, strict } = fields;
  if (typeof name !== 'string' || !/^[a-zA-Z0-9_-]{1,64}$/.test(name) || !isRecord(schema)) return null;
  if (description !== undefined && typeof description !== 'string') return null;
  if (strict != null && typeof strict !== 'boolean') return null;
  if (!validSchemaShape(schema)) return null;
  return {
    type: 'json_schema', name, schema,
    ...(description !== undefined ? { description } : {}),
    ...(strict !== undefined ? { strict } : {}),
  };
}

export function readOpenAiFormat(value: unknown, source: 'chat' | 'responses'): CanonicalOutputFormat | null | undefined {
  if (value === undefined) return undefined;
  if (!isRecord(value)) return null;
  if (value.type === 'text' || value.type === 'json_object') {
    if (value.schema !== undefined || value.json_schema !== undefined) return null;
    return { type: value.type };
  }
  if (value.type !== 'json_schema') return null;
  const fields = source === 'chat' ? value.json_schema : value;
  return isRecord(fields) ? schemaFormat(fields) : null;
}

export function readMessagesFormat(config: unknown): CanonicalOutputFormat | null | undefined {
  if (!isRecord(config) || config.format === undefined) return undefined;
  const format = config.format;
  return isRecord(format) && format.type === 'json_schema'
    ? schemaFormat({ name: 'response', schema: format.schema }) : null;
}

export function readGeminiFormat(config: unknown): CanonicalOutputFormat | null | undefined {
  if (!isRecord(config)) return undefined;
  const { responseMimeType, responseJsonSchema, responseSchema } = config;
  if (config.responseFormat !== undefined) return null;
  if (responseJsonSchema !== undefined || responseSchema !== undefined) {
    if (responseMimeType !== undefined && responseMimeType !== 'application/json') return null;
    if (responseJsonSchema !== undefined && responseSchema !== undefined) return null;
    const schema = responseJsonSchema === undefined ? normalizeGeminiSchema(responseSchema) : responseJsonSchema;
    return schemaFormat({ name: 'response', schema });
  }
  if (responseMimeType === 'application/json') return { type: 'json_object' };
  return responseMimeType === undefined || responseMimeType === 'text/plain' ? undefined : null;
}

export function toChatFormat(format: CanonicalOutputFormat) {
  if (format.type !== 'json_schema') return format;
  const { type, ...json_schema } = format;
  return { type, json_schema };
}

export function toGeminiFormat(format: CanonicalOutputFormat | undefined) {
  if (!format || format.type === 'text') return {};
  return {
    responseMimeType: 'application/json',
    ...(format.type === 'json_schema' ? { responseJsonSchema: format.schema } : {}),
  };
}
