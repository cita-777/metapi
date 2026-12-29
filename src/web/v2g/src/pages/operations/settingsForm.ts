import { useMemo, useState } from 'react';
import { settingsSavedSchema } from '../../../../../shared/operationResults';
import {
  parseContract,
  runtimeSettingsPatchSchema,
  type RuntimeSettingsView,
} from '../../../../domain/operationsContracts';
import type { RuntimeSettingsPayload } from '../../../../api';
import type { AsyncResource } from '../../../../components/useAsyncResource';
import { isRecord } from '../../../../valueHelpers';
import { api, useOperationsAction } from './useOperations';

export type SettingsDraft = Record<string, unknown>;

export type SettingsField = {
  key: keyof RuntimeSettingsPayload;
  label: string;
  /** 不写时是单行文字。`models` 和 `brands` 从列表里选，`list` 每行一个。 */
  kind?:
    | 'boolean'
    | 'number'
    | 'list'
    | 'models'
    | 'brands'
    | 'rules'
    | 'secret'
    | 'cron'
    | 'weights';
  hint?: string;
  placeholder?: string;
  /** 数字后面的单位。 */
  unit?: string;
  /** 数值很大时可以换单位填写，从小到大排列；保存的始终是第一个单位的数。 */
  units?: readonly { label: string; factor: number }[];
  min?: number;
  max?: number;
  decimal?: boolean;
  /** 0 有特殊含义时写在这里，例如“不限”。输入框留空就是 0。 */
  zero?: string;
  required?: boolean;
  options?: Array<{ value: string; label: string; hint?: string }>;
  /** 依赖其他字段时才显示，例如关闭清理后不显示清理时间。隐藏的字段不会提交。 */
  when?: (draft: SettingsDraft) => boolean;
  /** 机密字段可以随机生成一个，这样的字段不能清除。 */
  generate?: () => string;
  /** 除类型和范围以外的格式要求，返回要显示的错误。 */
  check?: (value: string) => string | undefined;
  /** 打开这个开关前先说明影响。 */
  confirm?: { title: string; description: string; label: string };
};

/** 输入框里的值：数字和多行列表按文本编辑，保存时再转换。机密内容不回显。 */
function editableValue(field: SettingsField, value: unknown): unknown {
  switch (field.kind) {
    case 'secret':
      return '';
    case 'list':
      return Array.isArray(value) ? value.join('\n') : '';
    case 'number':
      return field.zero && value === 0 ? '' : String(value ?? '');
    default:
      return value;
  }
}

function submittedValue(field: SettingsField, value: unknown): unknown {
  switch (field.kind) {
    case 'number':
      return Number(value);
    case 'list':
      return String(value)
        .split(/\r?\n|,/)
        .map((item) => item.trim())
        .filter(Boolean);
    default:
      return typeof value === 'string' ? value.trim() : value;
  }
}

/** 能整除的最大单位，2592000 秒显示成 30 天。 */
export function readUnit(units: NonNullable<SettingsField['units']>, value: string) {
  const base = Number(value);
  const fits = units.filter(({ factor }) => base >= factor && base % factor === 0);
  return fits.at(-1) ?? units[0]!;
}

function rangeError(field: SettingsField, value: string) {
  const { zero, decimal, units } = field;
  const readable = (limit: number) => {
    if (!units) return String(limit);
    const { label, factor } = readUnit(units, String(limit));
    return `${limit / factor} ${label}`;
  };
  if (!value.trim()) return zero ? undefined : '不能为空';
  const number = Number(value);
  if (!Number.isFinite(number)) return '请填数字';
  if (zero && number === 0) return undefined;
  if (!decimal && !Number.isInteger(number)) return '请填整数';
  if (number < (field.min ?? -Infinity) || number > (field.max ?? Infinity)) {
    const min = field.min === undefined ? '' : readable(field.min);
    const max = field.max === undefined ? '' : readable(field.max);
    if (!min) return `不能大于 ${max}`;
    return max ? `请填 ${min} 到 ${max}` : `不能小于 ${min}`;
  }
  return undefined;
}

export function fieldError(field: SettingsField, value: unknown): string | undefined {
  if (field.kind === 'number') return rangeError(field, String(value ?? ''));
  if (field.kind === 'weights')
    return isRecord(value) &&
      Object.values(value).every((weight) => typeof weight === 'number' && weight >= 0)
      ? undefined
      : '每一项都要填不小于 0 的数字';
  if (field.kind === 'cron')
    return /^\S+(\s+\S+){4,5}$/.test(String(value ?? '').trim())
      ? undefined
      : '要写 5 段，用空格隔开';
  if (typeof value !== 'string') return undefined;
  if (!value.trim()) return field.required ? '不能为空' : undefined;
  return field.check?.(value.trim());
}

const same = (left: unknown, right: unknown) =>
  left === right || JSON.stringify(left) === JSON.stringify(right);

/** 机密字段的草稿：空字符串表示不修改，null 表示保存后清除。 */
export const CLEARED = null;

/**
 * 一组设置共用的草稿。只记录改过的字段，其余始终跟随服务器上的值；
 * 保存时只提交改过而且正在显示的字段。
 */
export function useSettingsForm(
  resource: Pick<AsyncResource<RuntimeSettingsView>, 'data' | 'reload'>,
  fields: readonly SettingsField[],
) {
  const action = useOperationsAction();
  const [edits, setEdits] = useState<SettingsDraft>({});
  // 离开过的字段和点过保存之后才提示错误，不在刚开始输入时打断。
  const [checked, setChecked] = useState<ReadonlySet<string>>(new Set());
  const [saving, setSaving] = useState(false);
  const [pendingApplication, setPendingApplication] = useState(false);
  const settings = resource.data;
  const saved = useMemo(() => {
    const stored: SettingsDraft = { ...settings };
    return Object.fromEntries(
      fields.map((field) => [field.key, editableValue(field, stored[field.key])]),
    );
  }, [settings, fields]);
  const draft: SettingsDraft = { ...saved, ...edits };
  const masked = (key: string) => String((settings as SettingsDraft | null)?.[`${key}Masked`] ?? '');
  const visible = fields.filter((field) => field.when?.(draft) ?? true);
  const changed = visible.filter(
    (field) => field.key in edits && !same(edits[field.key], saved[field.key]),
  );
  const errors = new Map<string, string>();
  for (const field of visible) {
    // 没有动过的旧值不检查，避免以前允许的设置挡住这一次保存。
    if (!field.required && !changed.includes(field)) continue;
    if (field.kind === 'secret' && draft[field.key] === '' && masked(field.key)) continue;
    const error = fieldError(field, draft[field.key] ?? '');
    if (error) errors.set(field.key, error);
  }

  /** `extra` 是和这次修改一起保存的其他设置。填错或保存失败时返回 false。 */
  const save = async (extra?: RuntimeSettingsPayload): Promise<boolean> => {
    setPendingApplication(false);
    setChecked(new Set(visible.map((field) => field.key)));
    if (errors.size > 0) return false;
    if (changed.length === 0 && !extra) return true;
    const cleared = changed.filter((field) => edits[field.key] === CLEARED);
    const payload = {
      ...extra,
      ...Object.fromEntries(
        changed
          .filter((field) => !cleared.includes(field))
          .map((field) => [field.key, submittedValue(field, edits[field.key])]),
      ),
      ...(cleared.length > 0 ? { clearSecrets: cleared.map((field) => field.key) } : {}),
    };
    setSaving(true);
    try {
      const result = await action.run(
        (options) => api.settings.save(
          parseContract(runtimeSettingsPatchSchema, payload, '提交的设置格式无效，请检查填写的内容'),
          options,
        ),
        ['settings'],
        '设置已保存',
      );
      const receipt = settingsSavedSchema.safeParse(result);
      if (!receipt.success) return false;
      setPendingApplication(!receipt.data.success);
      // 落库后即使暂未生效也不能再提交，只能重试应用。
      // 等新值读回来再丢掉草稿，界面不会闪回旧值；保存期间又改过的字段继续保留。
      await resource.reload({ silent: true, dedupe: true });
      setEdits((current) =>
        Object.fromEntries(
          Object.entries(current).filter(([key, value]) => value !== edits[key] || !receipt.data.persistedFields.includes(key)),
        ),
      );
      setChecked(new Set());
      return receipt.data.success;
    } finally {
      setSaving(false);
    }
  };

  return {
    settings,
    draft,
    visible,
    changed,
    errors,
    masked,
    /** 应该显示出来的错误。 */
    errorOf: (key: string) => (checked.has(key) ? errors.get(key) : undefined),
    set: (key: string, value: unknown) => setEdits((current) => ({ ...current, [key]: value })),
    touch: (key: string) =>
      setChecked((current) => (current.has(key) ? current : new Set(current).add(key))),
    save,
    discard: () => {
      setEdits({});
      setChecked(new Set());
    },
    busy: saving || action.busy,
    /** 已落库的字段会从草稿移除，但仍需解释为什么没有继续发送测试。 */
    error: changed.length > 0 || pendingApplication ? action.error : '',
  };
}

export type SettingsForm = ReturnType<typeof useSettingsForm>;
