import { asTrimmedString, isRecord, cloneJsonValue } from '../shared/values.js';
import { isRetiredPlatform, normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { minimatch } from 'minimatch';

// 迁移前的规则按原平台划分，不能用 URL 推断归属（同址站点和自定义域名均可能存在）。
export const LEGACY_PAYLOAD_PROTOCOL = 'anyrouter';
let legacySites = new Set<number>();

export function setLegacyPayloadSites(ids: number[]) {
  legacySites = new Set(ids);
}

export function isLegacyPayloadSite(siteId: number) {
  return legacySites.has(siteId);
}

export function forgetLegacyPayloadSite(siteId: number) {
  legacySites.delete(siteId);
}

export function hasLegacyPayloadProtocol(site: { id: number; platform: string }) {
  return normalizePlatformAlias(site.platform) === 'new-api' && isLegacyPayloadSite(site.id);
}

type PayloadRuleModel = {
  name: string;
  protocol?: string;
};

type PayloadValueRule = {
  models: PayloadRuleModel[];
  params: Record<string, unknown>;
};

type PayloadFilterRule = {
  models: PayloadRuleModel[];
  params: string[];
};

export type PayloadRulesConfig = {
  default: PayloadValueRule[];
  defaultRaw: PayloadValueRule[];
  override: PayloadValueRule[];
  overrideRaw: PayloadValueRule[];
  filter: PayloadFilterRule[];
};

type PayloadRulesParseSuccess = {
  success: true;
  normalized: PayloadRulesConfig;
};

type PayloadRulesParseFailure = {
  success: false;
  message: string;
};

export type PayloadRulesParseResult = PayloadRulesParseSuccess | PayloadRulesParseFailure;

function toPathSegments(path: string): string[] {
  const segments = path.split('.');
  let count = 0;
  for (const part of segments) {
    const name = part.trim();
    if (name) segments[count++] = name;
  }
  segments.length = count;
  return segments;
}

function parseIndexSegment(segment: string): number | null {
  if (!/^\d+$/.test(segment)) return null;
  const parsed = Number.parseInt(segment, 10);
  return Number.isFinite(parsed) ? parsed : null;
}

function hasPath(target: unknown, segments: string[]): boolean {
  if (segments.length <= 0) return false;

  let current: unknown = target;
  for (const segment of segments) {
    const index = parseIndexSegment(segment);
    if (index !== null) {
      if (!Array.isArray(current) || index >= current.length) return false;
      current = current[index];
      continue;
    }
    if (!isRecord(current) || !Object.prototype.hasOwnProperty.call(current, segment)) return false;
    current = current[segment];
  }
  return true;
}

const VALUE_SECTIONS = ['default', 'defaultRaw', 'override', 'overrideRaw'] as const;
const REMOVE = Symbol('remove');

// 只复制本次改写经过的容器。其余子树只读，后续规则按照写入顺序看到此前的改动。
function editPath(target: Record<string, unknown>, segments: string[], value: unknown, owned: Set<object>): void {
  let current: Record<string, unknown> | unknown[] = target;
  for (let i = 0; i < segments.length; i += 1) {
    const segment = segments[i];
    const index = parseIndexSegment(segment);
    if (Array.isArray(current) !== (index !== null)) return;
    const key = index ?? segment;
    const last = i === segments.length - 1;
    if (last && value === REMOVE) {
      if (Array.isArray(current)) current.splice(Number(key), 1);
      else delete current[key];
      return;
    }

    let next: Record<string, unknown> | unknown[] | undefined;
    if (!last) {
      const previous: unknown = Object.hasOwn(current, key) ? Reflect.get(current, key) : undefined;
      if (Array.isArray(previous) || isRecord(previous)) {
        if (owned.has(previous)) {
          current = previous;
          continue;
        }
        next = Array.isArray(previous) ? previous.slice() : { ...previous };
      } else {
        if (value === REMOVE) return;
        next = parseIndexSegment(segments[i + 1]) === null ? {} : [];
      }
      owned.add(next);
    }
    const field = next ?? cloneJsonValue(value);
    if (Array.isArray(current)) {
      const position = Number(key);
      const length = current.length;
      current[position] = field;
      if (position > length) current.fill(undefined, length, position);
    } else if (key === '__proto__') {
      Object.defineProperty(current, key, { value: field, writable: true, configurable: true, enumerable: true });
    } else current[key] = field;
    if (!next) return;
    current = next;
  }
}

function normalizePayloadRuleModels(value: unknown): PayloadRuleModel[] {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => {
      if (!isRecord(item)) return null;
      const name = asTrimmedString(item.name);
      if (!name) return null;
      const protocol = asTrimmedString(item.protocol);
      if (isRetiredPlatform(protocol)) return null;
      return {
        name,
        ...(protocol ? { protocol } : {}),
      };
    })
    .filter((item): item is PayloadRuleModel => !!item);
}

function normalizePayloadValueRules(value: unknown): PayloadValueRule[] {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => {
      if (!isRecord(item)) return null;
      const models = normalizePayloadRuleModels(item.models);
      const params = isRecord(item.params) ? cloneJsonValue(item.params) : null;
      if (models.length <= 0 || !params) return null;
      return { models, params };
    })
    .filter((item): item is PayloadValueRule => !!item);
}

function normalizePayloadFilterRules(value: unknown): PayloadFilterRule[] {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => {
      if (!isRecord(item)) return null;
      const models = normalizePayloadRuleModels(item.models);
      const params = Array.isArray(item.params)
        ? item.params
          .map((entry) => asTrimmedString(entry))
          .filter((entry) => entry.length > 0)
        : [];
      if (models.length <= 0 || params.length <= 0) return null;
      return { models, params };
    })
    .filter((item): item is PayloadFilterRule => !!item);
}

function modelRuleMatches(rule: PayloadRuleModel, protocols: string[], candidates: string[]): boolean {
  if (!rule.name || candidates.length <= 0) return false;
  const ruleProtocol = rule.protocol?.trim().toLowerCase();
  if (ruleProtocol && !protocols.includes(ruleProtocol) && (protocols[0] || ruleProtocol === LEGACY_PAYLOAD_PROTOCOL)) return false;
  return candidates.some((candidate) => minimatch(candidate, rule.name, { nocase: true }));
}

function parseRawRuleValue(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  try {
    return JSON.parse(trimmed);
  } catch {
    return undefined;
  }
}

export function createEmptyPayloadRulesConfig(): PayloadRulesConfig {
  return {
    default: [],
    defaultRaw: [],
    override: [],
    overrideRaw: [],
    filter: [],
  };
}

export function normalizePayloadRulesConfig(value: unknown): PayloadRulesConfig {
  if (!isRecord(value)) return createEmptyPayloadRulesConfig();
  return {
    default: normalizePayloadValueRules(value.default),
    defaultRaw: normalizePayloadValueRules(value.defaultRaw ?? value['default-raw']),
    override: normalizePayloadValueRules(value.override),
    overrideRaw: normalizePayloadValueRules(value.overrideRaw ?? value['override-raw']),
    filter: normalizePayloadFilterRules(value.filter),
  };
}

const PAYLOAD_RULE_SECTION_LABELS = {
  default: 'default',
  defaultRaw: 'default-raw',
  override: 'override',
  overrideRaw: 'override-raw',
  filter: 'filter',
} as const;

const PAYLOAD_RULE_ALLOWED_KEYS = new Set([
  'default',
  'defaultRaw',
  'default-raw',
  'override',
  'overrideRaw',
  'override-raw',
  'filter',
]);

function getPayloadRulesSectionValue(value: Record<string, unknown>, key: keyof typeof PAYLOAD_RULE_SECTION_LABELS): unknown {
  if (key === 'defaultRaw') return value.defaultRaw ?? value['default-raw'];
  if (key === 'overrideRaw') return value.overrideRaw ?? value['override-raw'];
  return value[key];
}

function hasConflictingPayloadRuleSectionKeys(value: Record<string, unknown>, camelKey: 'defaultRaw' | 'overrideRaw', dashedKey: 'default-raw' | 'override-raw'): boolean {
  return Object.prototype.hasOwnProperty.call(value, camelKey) && Object.prototype.hasOwnProperty.call(value, dashedKey);
}

function validatePayloadRuleModelsInput(value: unknown, section: string, ruleIndex: number): string | null {
  if (!Array.isArray(value) || value.length <= 0) {
    return `Payload 规则 ${section} 第 ${ruleIndex} 条的 models 必须是非空数组`;
  }

  for (let modelIndex = 0; modelIndex < value.length; modelIndex += 1) {
    const model = value[modelIndex];
    if (!isRecord(model)) {
      return `Payload 规则 ${section} 第 ${ruleIndex} 条的 models[${modelIndex + 1}] 必须是对象`;
    }
    if (!asTrimmedString(model.name)) {
      return `Payload 规则 ${section} 第 ${ruleIndex} 条的 models[${modelIndex + 1}].name 不能为空`;
    }
    if (isRetiredPlatform(model.protocol)) {
      return 'Payload 规则包含已停止支持的上游平台';
    }
    if (model.protocol !== undefined && typeof model.protocol !== 'string') {
      return `Payload 规则 ${section} 第 ${ruleIndex} 条的 models[${modelIndex + 1}].protocol 必须是字符串`;
    }
  }

  return null;
}

function validatePayloadValueRuleSectionInput(value: unknown, section: string, raw: boolean): string | null {
  if (value === undefined) return null;
  if (!Array.isArray(value)) {
    return `Payload 规则 ${section} 必须是数组`;
  }

  for (let index = 0; index < value.length; index += 1) {
    const item = value[index];
    if (!isRecord(item)) {
      return `Payload 规则 ${section} 第 ${index + 1} 条必须是对象`;
    }

    const modelsError = validatePayloadRuleModelsInput(item.models, section, index + 1);
    if (modelsError) return modelsError;

    if (!isRecord(item.params) || Object.keys(item.params).length <= 0) {
      return `Payload 规则 ${section} 第 ${index + 1} 条的 params 必须是非空对象`;
    }

    for (const [path, rawValue] of Object.entries(item.params)) {
      if (!path.trim()) {
        return `Payload 规则 ${section} 第 ${index + 1} 条包含空参数路径`;
      }
      if (!raw) continue;
      if (typeof rawValue !== 'string') continue;
      const trimmed = rawValue.trim();
      if (!trimmed) {
        return `Payload 规则 ${section} 第 ${index + 1} 条的 ${path} 不能为空字符串`;
      }
      try {
        JSON.parse(trimmed);
      } catch {
        return `Payload 规则 ${section} 第 ${index + 1} 条的 ${path} 不是合法 JSON`;
      }
    }
  }

  return null;
}

function validatePayloadFilterRuleSectionInput(value: unknown, section: string): string | null {
  if (value === undefined) return null;
  if (!Array.isArray(value)) {
    return `Payload 规则 ${section} 必须是数组`;
  }

  for (let index = 0; index < value.length; index += 1) {
    const item = value[index];
    if (!isRecord(item)) {
      return `Payload 规则 ${section} 第 ${index + 1} 条必须是对象`;
    }

    const modelsError = validatePayloadRuleModelsInput(item.models, section, index + 1);
    if (modelsError) return modelsError;

    if (!Array.isArray(item.params) || item.params.length <= 0) {
      return `Payload 规则 ${section} 第 ${index + 1} 条的 params 必须是非空字符串数组`;
    }

    for (let pathIndex = 0; pathIndex < item.params.length; pathIndex += 1) {
      if (!asTrimmedString(item.params[pathIndex])) {
        return `Payload 规则 ${section} 第 ${index + 1} 条的 params[${pathIndex + 1}] 不能为空`;
      }
    }
  }

  return null;
}

export function parsePayloadRulesConfigInput(value: unknown): PayloadRulesParseResult {
  if (value == null) {
    return { success: true, normalized: createEmptyPayloadRulesConfig() };
  }
  if (!isRecord(value)) {
    return { success: false, message: 'Payload 规则必须是 JSON 对象' };
  }

  if (hasConflictingPayloadRuleSectionKeys(value, 'defaultRaw', 'default-raw')) {
    return { success: false, message: 'Payload 规则不能同时包含 defaultRaw 和 default-raw' };
  }
  if (hasConflictingPayloadRuleSectionKeys(value, 'overrideRaw', 'override-raw')) {
    return { success: false, message: 'Payload 规则不能同时包含 overrideRaw 和 override-raw' };
  }

  const unknownKeys = Object.keys(value).filter((key) => !PAYLOAD_RULE_ALLOWED_KEYS.has(key));
  if (unknownKeys.length > 0) {
    return {
      success: false,
      message: `Payload 规则包含未知分组：${unknownKeys.join(', ')}`,
    };
  }

  const valueSectionError = validatePayloadValueRuleSectionInput(value.default, PAYLOAD_RULE_SECTION_LABELS.default, false)
    ?? validatePayloadValueRuleSectionInput(getPayloadRulesSectionValue(value, 'defaultRaw'), PAYLOAD_RULE_SECTION_LABELS.defaultRaw, true)
    ?? validatePayloadValueRuleSectionInput(value.override, PAYLOAD_RULE_SECTION_LABELS.override, false)
    ?? validatePayloadValueRuleSectionInput(getPayloadRulesSectionValue(value, 'overrideRaw'), PAYLOAD_RULE_SECTION_LABELS.overrideRaw, true)
    ?? validatePayloadFilterRuleSectionInput(value.filter, PAYLOAD_RULE_SECTION_LABELS.filter);
  if (valueSectionError) {
    return {
      success: false,
      message: valueSectionError,
    };
  }

  return {
    success: true,
    normalized: normalizePayloadRulesConfig(value),
  };
}

type PayloadRuleContext = {
  rules: PayloadRulesConfig;
  modelName?: string;
  requestedModel?: string;
  protocol?: string;
  siteId?: number;
};

function payloadRuleMatcher(input: PayloadRuleContext) {
  const rules = input.rules;
  const hasAnyRules = rules.default.length > 0
    || rules.defaultRaw.length > 0
    || rules.override.length > 0
    || rules.overrideRaw.length > 0
    || rules.filter.length > 0;
  if (!hasAnyRules) return null;

  const candidates = Array.from(new Set(
    [input.modelName, input.requestedModel]
      .map((value) => value?.trim() ?? '')
      .filter((value) => value.length > 0),
  ));
  if (candidates.length <= 0) return null;

  const raw = input.protocol?.trim().toLowerCase() ?? '';
  const protocols = [raw, normalizePlatformAlias(raw)];
  if (input.siteId && hasLegacyPayloadProtocol({ id: input.siteId, platform: raw })) {
    protocols.push(LEGACY_PAYLOAD_PROTOCOL);
  }
  return (models: PayloadRuleModel[]) => models.some((rule) => modelRuleMatches(rule, protocols, candidates));
}

export function matchesPayloadRules(input: PayloadRuleContext): boolean {
  const matches = payloadRuleMatcher(input);
  return !!matches && Object.values(input.rules).some((group) =>
    group.some((rule: PayloadValueRule | PayloadFilterRule) => matches(rule.models)));
}

export function applyPayloadRules(input: PayloadRuleContext & { payload: Record<string, unknown> }): Record<string, unknown> {
  const matches = payloadRuleMatcher(input);
  if (!matches) return input.payload;
  const { rules } = input;
  const original = input.payload;
  let output: Record<string, unknown> | undefined;
  const appliedDefaults = new Set<string>();
  const owned = new Set<object>();
  for (const section of VALUE_SECTIONS) {
    const defaults = section === 'default' || section === 'defaultRaw';
    const raw = section === 'defaultRaw' || section === 'overrideRaw';
    for (const rule of rules[section]) {
      if (!matches(rule.models)) continue;
      for (const [key, value] of Object.entries(rule.params)) {
        const path = key.trim();
        if (!path || (defaults && appliedDefaults.has(path))) continue;
        const segments = toPathSegments(path);
        if (defaults && hasPath(original, segments)) continue;
        const parsed = raw ? parseRawRuleValue(value) : value;
        if (raw && parsed === undefined) continue;
        editPath(output ??= { ...original }, segments, parsed, owned);
        if (defaults) appliedDefaults.add(path);
      }
    }
  }

  for (const rule of rules.filter) {
    if (!matches(rule.models)) continue;
    for (const path of rule.params) {
      if (path.trim()) editPath(output ??= { ...original }, toPathSegments(path), REMOVE, owned);
    }
  }

  return output ?? original;
}
