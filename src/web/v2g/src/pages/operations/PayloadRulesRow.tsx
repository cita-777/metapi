import { useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { Choice, Editor } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/controls';
import { Textarea } from '@/components/ui/primitives';
import { PAYLOAD_RULE_PROTOCOL_OPTIONS } from '../../../../domain/payloadRuleProtocolOptions';
import {
  createCodexDefaultHighReasoningVisualPreset,
  createVisualPayloadRule,
  payloadRulesToVisualRules,
  visualRulesToPayloadRules,
  type PayloadRuleAction,
  type VisualPayloadRule,
} from '../../../../domain/payloadRulesVisual';
import { isRecord } from '../../../../valueHelpers';
import type { SettingsField, SettingsForm } from './settingsForm';
import { SettingRow } from './SettingsRows';
import { api, useOperationsAction } from './useOperations';

const EXAMPLE = `{
  "override": [
    { "models": [{ "name": "gpt-*" }], "params": { "reasoning.effort": "high" } }
  ]
}`;

const ACTIONS = [
  { value: 'default', label: '默认填入' },
  { value: 'override', label: '强制覆盖' },
  { value: 'filter', label: '删除字段' },
];

/**
 * 服务器还有两个 -raw 分组，内容同样是 JSON，只是存成了文本。
 * 界面上不分开，已有的规则原样留在原来的分组里。
 */
const isRaw = (action: PayloadRuleAction) => action.endsWith('-raw');
const plain = (action: PayloadRuleAction) => action.replace(/-raw$/, '');

function withAction(rule: VisualPayloadRule, next: string): VisualPayloadRule {
  if (next === 'filter') return { ...rule, action: 'filter', value: '', valueMode: 'text' };
  const raw = isRaw(rule.action);
  if (next === 'override') return { ...rule, action: raw ? 'override-raw' : 'override' };
  return { ...rule, action: raw ? 'default-raw' : 'default' };
}

function withMode(rule: VisualPayloadRule, next: string): VisualPayloadRule {
  if (next === 'json') return { ...rule, valueMode: 'json' };
  return {
    ...rule,
    valueMode: 'text',
    action: plain(rule.action) === 'override' ? 'override' : 'default',
  };
}

type Parsed = { success: true; value: Record<string, unknown> } | { success: false; message: string };

function parseRules(text: string): Parsed {
  if (!text.trim()) return { success: true, value: {} };
  try {
    const value: unknown = JSON.parse(text);
    return isRecord(value)
      ? { success: true, value }
      : { success: false, message: '最外层要是一对花括号' };
  } catch {
    return { success: false, message: '不是有效的 JSON，请检查括号、引号和逗号' };
  }
}

/** 空的分组不显示；一条规则都没有时整个留空，让占位的例子露出来。 */
function printRules(value: Record<string, unknown>): string {
  const filled = Object.entries(value).filter(
    ([, items]) => !Array.isArray(items) || items.length > 0,
  );
  return filled.length > 0 ? JSON.stringify(Object.fromEntries(filled), null, 2) : '';
}

/** 规则在抽屉里逐条编辑，点保存直接生效，不进入页面的保存条。 */
export function PayloadRulesRow({ field, form }: { field: SettingsField; form: SettingsForm }) {
  const [open, setOpen] = useState(false);
  const saved = form.settings?.payloadRules ?? {};
  const count = payloadRulesToVisualRules(saved).length;
  return (
    <SettingRow label={field.label} hint={field.hint}>
      <div className="flex shrink-0 items-center gap-3">
        {count > 0 && <span className="cb-muted text-control tabular-nums">{`${count} 条`}</span>}
        <Button
          variant="secondary"
          size="sm"
          aria-label={`编辑${field.label}`}
          onClick={() => setOpen(true)}
        >
          编辑
        </Button>
      </div>
      {open && (
        <PayloadRulesEditor title={field.label} saved={saved} onClose={() => setOpen(false)} />
      )}
    </SettingRow>
  );
}

function PayloadRulesEditor({
  title,
  saved,
  onClose,
}: {
  title: string;
  saved: Record<string, unknown>;
  onClose: () => void;
}) {
  const action = useOperationsAction();
  const [mode, setMode] = useState('list');
  // 逐条填写会拆开一条规则里的多个模型，没有改动时直接用原来的内容。
  const [loaded, setLoaded] = useState(() => ({ rules: payloadRulesToVisualRules(saved), value: saved }));
  const [rules, setRules] = useState(loaded.rules);
  const [text, setText] = useState('');
  const [error, setError] = useState('');
  const parsed = () => {
    if (mode === 'json') return parseRules(text);
    return rules === loaded.rules
      ? { success: true as const, value: loaded.value }
      : visualRulesToPayloadRules(rules);
  };
  // 按内容比较，只切换编辑方式不算改动。
  const draft = parsed();

  const update = (rule: VisualPayloadRule) =>
    setRules((current) => current.map((item) => (item.id === rule.id ? rule : item)));

  const switchMode = (next: string) => {
    if (next === mode) return;
    const result = parsed();
    setError(result.success ? '' : result.message);
    if (!result.success) return;
    if (next === 'json') setText(printRules(result.value));
    else {
      const reloaded = { rules: payloadRulesToVisualRules(result.value), value: result.value };
      setLoaded(reloaded);
      setRules(reloaded.rules);
    }
    setMode(next);
  };

  const save = async () => {
    const value = parsed();
    setError(value.success ? '' : value.message);
    if (!value.success) return;
    const payloadRules = printRules(value.value) ? value.value : null;
    const result = await action.run(
      (options) => api.updateOperationsSettings({ payloadRules }, options),
      ['settings'],
      '规则已保存',
    );
    if (isRecord(result) && result.success === true) onClose();
  };

  return (
    <Editor
      title={title}
      draft={draft.success ? printRules(draft.value) : mode === 'json' ? text : rules}
      saveLabel="保存"
      saving={action.busy}
      error={error || action.error}
      onClose={onClose}
      onSave={() => void save()}
    >
      <Choice
        tiles
        label="编辑方式"
        value={mode}
        options={[
          { value: 'list', label: '逐条填写' },
          { value: 'json', label: 'JSON', translate: false },
        ]}
        onChange={switchMode}
      />
      {mode === 'json' ? (
        <Textarea
          aria-label={title}
          placeholder={EXAMPLE}
          value={text}
          onChange={(event) => setText(event.target.value)}
          className="min-h-80 font-mono text-xs md:text-xs"
        />
      ) : (
        <>
          {rules.length > 0 && (
            <ol className="divide-y divide-[var(--cb-line)] border-y border-[var(--cb-line)]">
              {rules.map((rule, index) => (
                <RuleItem
                  key={rule.id}
                  name={`第 ${index + 1} 条`}
                  rule={rule}
                  onChange={update}
                  onRemove={() =>
                    setRules((current) => current.filter((item) => item.id !== rule.id))
                  }
                />
              ))}
            </ol>
          )}
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              variant="secondary"
              onClick={() => setRules((current) => [...current, createVisualPayloadRule()])}
            >
              <Plus />
              添加规则
            </Button>
            {!rules.some((rule) => rule.path === 'reasoning.effort') && (
              <Button
                size="sm"
                variant="ghost"
                onClick={() =>
                  setRules((current) => [
                    ...current,
                    ...createCodexDefaultHighReasoningVisualPreset(),
                  ])
                }
              >
                Codex 默认高推理
              </Button>
            )}
          </div>
        </>
      )}
    </Editor>
  );
}

function RuleItem({
  name,
  rule,
  onChange,
  onRemove,
}: {
  name: string;
  rule: VisualPayloadRule;
  onChange: (rule: VisualPayloadRule) => void;
  onRemove: () => void;
}) {
  const known = PAYLOAD_RULE_PROTOCOL_OPTIONS.some((option) => option.value === rule.protocol);
  const json = rule.valueMode === 'json';
  return (
    <li aria-label={name} className="grid grid-cols-2 gap-2 py-4">
      <Input
        aria-label="模型"
        translate="no"
        autoComplete="off"
        placeholder="模型，如 gpt-*"
        value={rule.modelPattern}
        onChange={(event) => onChange({ ...rule, modelPattern: event.target.value })}
      />
      <Choice
        label="平台"
        value={rule.protocol}
        // 用 JSON 写过名单以外的平台时照样显示出来。
        options={[
          ...PAYLOAD_RULE_PROTOCOL_OPTIONS,
          ...(known ? [] : [{ value: rule.protocol, label: rule.protocol, translate: false }]),
        ]}
        onChange={(protocol) => onChange({ ...rule, protocol })}
      />
      <Input
        aria-label="字段"
        translate="no"
        autoComplete="off"
        placeholder="字段，如 top_p"
        value={rule.path}
        onChange={(event) => onChange({ ...rule, path: event.target.value })}
      />
      <div className="flex items-center gap-1">
        <Choice
          label="动作"
          value={plain(rule.action)}
          options={ACTIONS}
          onChange={(next) => onChange(withAction(rule, next))}
        />
        <Button size="icon-sm" variant="ghost" aria-label={`删除${name}`} onClick={onRemove}>
          <Trash2 />
        </Button>
      </div>
      {rule.action !== 'filter' && (
        <div className="col-span-2 flex items-start gap-2">
          <Textarea
            aria-label="值"
            translate="no"
            rows={1}
            placeholder={json ? 'JSON，如 0.7' : '值，如 high'}
            value={rule.value}
            onChange={(event) => onChange({ ...rule, value: event.target.value })}
            className="max-h-60 min-h-11 flex-1 resize-none py-2 leading-normal"
          />
          <Choice
            label="值的类型"
            value={rule.valueMode}
            options={[
              { value: 'text', label: '文本' },
              { value: 'json', label: 'JSON', translate: false },
            ]}
            onChange={(next) => onChange(withMode(rule, next))}
            className="w-28 shrink-0"
          />
        </div>
      )}
    </li>
  );
}
