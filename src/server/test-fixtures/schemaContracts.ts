import type { SchemaContract } from '../db/schemaContract.js';
import baseline from '../db/generated/fixtures/2026-03-14-baseline.schemaContract.json' with { type: 'json' };
import current from '../db/generated/schemaContract.json' with { type: 'json' };

// JSON 导入会把列类型等字面量拓宽成 string。生成产物与实际表结构由方言一致性测试比对。
export const baselineContract = baseline as SchemaContract;
export const currentContract = current as SchemaContract;
