import { cloneJsonValue, isRecord } from '../../shared/values.js';
import type { CanonicalOutputFormat } from './types.js';

const JSON_TYPES = new Set(['string', 'number', 'integer', 'boolean', 'object', 'array', 'null']);
const GEMINI_TYPES = new Map([...JSON_TYPES].map((type) => [type.toUpperCase(), type]));
const GEMINI_SIZE_LIMITS = ['minItems', 'maxItems', 'minLength', 'maxLength', 'minProperties', 'maxProperties'];

type Schema = Record<string, unknown>;

const MAX_SCHEMA_DEPTH = 64;
const MAX_SCHEMA_NODES = 10_000;

// 复制也会进入 enum、示例、默认值和扩展字段。在递归复制前按整个 JSON 树限量，
// 只计值（含容器），不解释用户的属性名。可空组合子展开后在校验入口再次检查。
export function withinSchemaBudget(schema: unknown): boolean {
  let remaining = MAX_SCHEMA_NODES;
  function visit(value: unknown, depth: number): boolean {
    if (depth > MAX_SCHEMA_DEPTH || --remaining < 0) return false;
    if (Array.isArray(value)) {
      if (value.length > remaining) return false;
      for (const child of value) if (!visit(child, depth + 1)) return false;
    } else if (isRecord(value)) {
      for (const key in value) {
        if (Object.hasOwn(value, key) && !visit(value[key], depth + 1)) return false;
      }
    }
    return true;
  }
  return visit(schema, 1);
}

// 规范化与校验只进入相同的子 schema。属性名、示例和默认值都可能是用户数据。
function visitSchemaChildren(schema: Schema, visit: (child: Schema) => boolean): boolean {
  const child = (value: unknown) => typeof value === 'boolean' || (isRecord(value) && visit(value));
  for (const map of [
    schema.properties, schema.patternProperties, schema.defs, schema.$defs, schema.definitions, schema.dependentSchemas,
  ]) {
    if (map !== undefined && (!isRecord(map) || !Object.values(map).every(child))) return false;
  }
  for (const list of [schema.anyOf, schema.oneOf, schema.allOf, schema.prefixItems]) {
    if (list !== undefined && (!Array.isArray(list) || !list.every(child))) return false;
  }
  for (const value of [
    schema.items, schema.additionalProperties, schema.contains, schema.not, schema.if, schema.then, schema.else, schema.propertyNames,
  ]) {
    if (value !== undefined && !child(value)) return false;
  }
  return true;
}

function normalizeGeminiSchema(value: unknown) {
  if (!isRecord(value) || !withinSchemaBudget(value)) return null;
  const schema = cloneJsonValue(value);
  const normalizeType = (type: unknown) => typeof type === 'string' ? GEMINI_TYPES.get(type) ?? type : type;
  function visit(node: Schema): boolean {
    if (!visitSchemaChildren(node, visit)) return false;
    if (node.type !== undefined) {
      node.type = Array.isArray(node.type) ? node.type.map(normalizeType) : normalizeType(node.type);
    }
    for (const key of GEMINI_SIZE_LIMITS) {
      const raw = node[key];
      if (raw === undefined) continue;
      const limit = typeof raw === 'string' && /^\d+$/.test(raw) ? Number(raw) : raw;
      if (typeof limit !== 'number' || !Number.isSafeInteger(limit) || limit < 0) return false;
      node[key] = limit;
    }

    const { nullable } = node;
    if (nullable === undefined) return true;
    if (typeof nullable !== 'boolean') return false;
    delete node.nullable;
    if (!nullable) return true;
    if (node.type !== undefined) {
      const types = Array.isArray(node.type) ? node.type : [node.type];
      if (!types.length) return false;
      if (!types.includes('null')) node.type = [...types, 'null'];
    }
    if (Array.isArray(node.enum) && !node.enum.includes(null)) node.enum.push(null);

    // oneOf 的已有分支也可能接受 null，不能把 null 直接追加为互斥分支。
    const constraints = ['oneOf', 'allOf', 'not', 'if', 'then', 'else', '$ref', 'const'];
    if (constraints.some((key) => node[key] !== undefined)) {
      const branch: Schema = {};
      for (const key of [...constraints, 'anyOf']) {
        if (node[key] === undefined) continue;
        branch[key] = node[key];
        delete node[key];
      }
      node.anyOf = [branch, { type: 'null' }];
    } else if (Array.isArray(node.anyOf)) {
      node.anyOf.push({ type: 'null' });
    }
    return true;
  }
  return visit(schema) ? schema : null;
}

function validSchemaShape(schema: Schema): boolean {
  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.length || !types.every((type) => typeof type === 'string' && JSON_TYPES.has(type))) return false;
  }
  if (schema.required !== undefined && (!Array.isArray(schema.required)
    || !schema.required.every((key) => typeof key === 'string'))) return false;
  if (schema.enum !== undefined && !Array.isArray(schema.enum)) return false;
  return visitSchemaChildren(schema, validSchemaShape);
}

// undefined 表示未声明，null 表示声明了无法投射的格式。后者不能降级成无约束生成。
function schemaFormat(fields: Record<string, unknown>): CanonicalOutputFormat | null {
  const { name, schema, description, strict } = fields;
  if (typeof name !== 'string' || !/^[a-zA-Z0-9_-]{1,64}$/.test(name) || !isRecord(schema)) return null;
  if (description !== undefined && typeof description !== 'string') return null;
  if (strict != null && typeof strict !== 'boolean') return null;
  if (!withinSchemaBudget(schema) || !validSchemaShape(schema)) return null;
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
