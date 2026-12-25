import { asTrimmedString, isRecord } from '../valueHelpers.js';
export type PayloadRuleAction = 'default' | 'default-raw' | 'override' | 'override-raw' | 'filter';
export type VisualPayloadRuleValueMode = 'text' | 'json';

export type VisualPayloadRule = {
  id: string;
  action: PayloadRuleAction;
  modelPattern: string;
  protocol: string;
  path: string;
  value: string;
  valueMode: VisualPayloadRuleValueMode;
};

let payloadRuleIdCounter = 0;

function nextPayloadRuleId(): string {
  payloadRuleIdCounter += 1;
  return `payload-rule-${payloadRuleIdCounter}`;
}

function formatJsonValue(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

function parseFailure(error: unknown): string {
  return (error instanceof Error && error.message) || '解析失败';
}

function formatRawValue(value: unknown): string {
  return typeof value === 'string' ? value : formatJsonValue(value);
}

export function createVisualPayloadRule(input: Partial<VisualPayloadRule> = {}): VisualPayloadRule {
  return {
    id: input.id || nextPayloadRuleId(),
    action: input.action || 'default',
    modelPattern: input.modelPattern || '',
    protocol: input.protocol || '',
    path: input.path || '',
    value: input.value || '',
    valueMode: input.valueMode || 'text',
  };
}

export function isVisualPayloadRuleBlank(rule: VisualPayloadRule): boolean {
  return !rule.modelPattern.trim()
    && !rule.protocol.trim()
    && !rule.path.trim()
    && !rule.value.trim();
}

export function createCodexDefaultHighReasoningVisualPreset(): VisualPayloadRule[] {
  return [
    createVisualPayloadRule({
      action: 'default',
      modelPattern: 'gpt-*',
      protocol: 'codex',
      path: 'reasoning.effort',
      value: 'high',
      valueMode: 'text',
    }),
  ];
}

export function payloadRulesToVisualRules(value: unknown): VisualPayloadRule[] {
  if (!isRecord(value)) return [];

  const rules: VisualPayloadRule[] = [];
  const appendValueRules = (action: Exclude<PayloadRuleAction, 'filter'>, input: unknown) => {
    if (!Array.isArray(input)) return;
    for (const entry of input) {
      if (!isRecord(entry)) continue;
      const models = Array.isArray(entry.models) ? entry.models : [];
      const params = isRecord(entry.params) ? entry.params : null;
      if (!params) continue;
      for (const model of models) {
        if (!isRecord(model)) continue;
        const modelPattern = asTrimmedString(model.name);
        if (!modelPattern) continue;
        const protocol = asTrimmedString(model.protocol);
        for (const [path, rawValue] of Object.entries(params)) {
          const normalizedPath = asTrimmedString(path);
          if (!normalizedPath) continue;
          if (action === 'default-raw' || action === 'override-raw') {
            rules.push(createVisualPayloadRule({
              action,
              modelPattern,
              protocol,
              path: normalizedPath,
              value: formatRawValue(rawValue),
              valueMode: 'json',
            }));
            continue;
          }
          rules.push(createVisualPayloadRule({
            action,
            modelPattern,
            protocol,
            path: normalizedPath,
            value: typeof rawValue === 'string' ? rawValue : formatJsonValue(rawValue),
            valueMode: typeof rawValue === 'string' ? 'text' : 'json',
          }));
        }
      }
    }
  };

  const appendFilterRules = (input: unknown) => {
    if (!Array.isArray(input)) return;
    for (const entry of input) {
      if (!isRecord(entry)) continue;
      const models = Array.isArray(entry.models) ? entry.models : [];
      const params = Array.isArray(entry.params) ? entry.params : [];
      for (const model of models) {
        if (!isRecord(model)) continue;
        const modelPattern = asTrimmedString(model.name);
        if (!modelPattern) continue;
        const protocol = asTrimmedString(model.protocol);
        for (const path of params) {
          const normalizedPath = asTrimmedString(path);
          if (!normalizedPath) continue;
          rules.push(createVisualPayloadRule({
            action: 'filter',
            modelPattern,
            protocol,
            path: normalizedPath,
            value: '',
            valueMode: 'text',
          }));
        }
      }
    }
  };

  appendValueRules('default', value.default);
  appendValueRules('default-raw', value.defaultRaw ?? value['default-raw']);
  appendValueRules('override', value.override);
  appendValueRules('override-raw', value.overrideRaw ?? value['override-raw']);
  appendFilterRules(value.filter);

  return rules;
}

type PayloadRulesSerializeSuccess = {
  success: true;
  value: Record<string, unknown>;
};

type PayloadRulesSerializeFailure = {
  success: false;
  message: string;
};

export type VisualPayloadRulesSerializeResult = PayloadRulesSerializeSuccess | PayloadRulesSerializeFailure;

type AggregatedValueRule = {
  models: Array<{ name: string; protocol?: string }>;
  params: Record<string, unknown>;
};

type AggregatedFilterRule = {
  models: Array<{ name: string; protocol?: string }>;
  params: string[];
};

function buildModelRule(rule: VisualPayloadRule): { name: string; protocol?: string } {
  const protocol = rule.protocol.trim();
  return protocol ? { name: rule.modelPattern.trim(), protocol } : { name: rule.modelPattern.trim() };
}

function normalizeValueForRule(rule: VisualPayloadRule): { success: true; value: unknown } | PayloadRulesSerializeFailure {
  if (rule.action === 'filter') {
    return { success: true, value: undefined };
  }

  if (rule.action === 'default-raw' || rule.action === 'override-raw') {
    const trimmed = rule.value.trim();
    if (!trimmed) {
      return { success: false, message: '原始 JSON 值不能为空' };
    }
    try {
      JSON.parse(trimmed);
    } catch (error) {
      return { success: false, message: `原始 JSON 无效：${parseFailure(error)}` };
    }
    return { success: true, value: trimmed };
  }

  if (rule.valueMode === 'json') {
    const trimmed = rule.value.trim();
    if (!trimmed) {
      return { success: false, message: 'JSON 值不能为空' };
    }
    try {
      return { success: true, value: JSON.parse(trimmed) };
    } catch (error) {
      return { success: false, message: `JSON 值无效：${parseFailure(error)}` };
    }
  }

  if (!rule.value) {
    return { success: false, message: '文本值不能为空' };
  }
  return { success: true, value: rule.value };
}

function hasSameModel(entry: { models: Array<{ name: string; protocol?: string }> } | undefined, model: { name: string; protocol?: string }): boolean {
  return entry?.models[0].name === model.name && entry.models[0].protocol === model.protocol;
}

/** 服务端按顺序应用规则，所以只把匹配相同的相邻规则合成一条，不跨过其他规则。 */
export function visualRulesToPayloadRules(rules: VisualPayloadRule[]): VisualPayloadRulesSerializeResult {
  const sections = {
    default: [] as AggregatedValueRule[],
    'default-raw': [] as AggregatedValueRule[],
    override: [] as AggregatedValueRule[],
    'override-raw': [] as AggregatedValueRule[],
    filter: [] as AggregatedFilterRule[],
  };

  for (let index = 0; index < rules.length; index += 1) {
    const rule = rules[index];
    if (isVisualPayloadRuleBlank(rule)) continue;

    const modelPattern = rule.modelPattern.trim();
    if (!modelPattern) {
      return { success: false, message: `第 ${index + 1} 条规则缺少模型匹配` };
    }
    const path = rule.path.trim();
    if (!path) {
      return { success: false, message: `第 ${index + 1} 条规则缺少字段路径` };
    }

    const normalizedValue = normalizeValueForRule(rule);
    if (!normalizedValue.success) {
      return {
        success: false,
        message: `第 ${index + 1} 条规则保存失败：${normalizedValue.message}`,
      };
    }

    const model = buildModelRule(rule);
    if (rule.action === 'filter') {
      const last = sections.filter.at(-1);
      if (last && hasSameModel(last, model)) last.params.push(path);
      else sections.filter.push({ models: [model], params: [path] });
      continue;
    }

    const targetSection = sections[rule.action];
    const last = targetSection.at(-1);
    // 同一字段写了两次时分成两条，合在一起会丢掉其中一个值。
    if (last && hasSameModel(last, model) && !Object.hasOwn(last.params, path)) last.params[path] = normalizedValue.value;
    else targetSection.push({ models: [model], params: { [path]: normalizedValue.value } });
  }

  return { success: true, value: sections };
}
