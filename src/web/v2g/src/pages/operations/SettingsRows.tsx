import { useEffect, useId, useRef, useState, type ComponentProps, type ReactNode } from 'react';
import { ChevronDown, Copy } from 'lucide-react';
import { z } from 'zod';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { InkDock } from '@/components/shared/InkDock';
import { Choice, copyText } from '@/components/shared/ManagementUi';
import { TagPicker } from '@/components/shared/TagPicker';
import { Button } from '@/components/ui/button';
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
  Input,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Switch,
} from '@/components/ui/controls';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/overlays';
import { Textarea } from '@/components/ui/primitives';
import { useDomainResource } from '@/app/domainResources';
import { cn } from '@/lib/utils';
import { getAllBrands } from '../../../../components/brandRegistry';
import { ROUTING_PROFILE_PRESETS, resolveRoutingProfilePreset } from '../../../../domain/routingProfiles';
import { isRecord } from '../../../../valueHelpers';
import { CronField } from './CronField';
import { CLEARED, readUnit, type SettingsField, type SettingsForm } from './settingsForm';
import { api } from './useOperations';

const ROWS = 'divide-y divide-[var(--cb-line)]';

/** 一组相关设置：同一张纸面，行与行之间只有一条内缩的细线。 */
export function SettingsGroup({ children }: { children: ReactNode }) {
  return <section className={cn('cb-pane px-6 max-sm:px-5', ROWS)}>{children}</section>;
}

/** 有改动时出现在页面底部，一次保存全部。 */
export function SaveDock({
  form,
  onSave,
  returnTo,
}: {
  form: SettingsForm;
  onSave: () => void;
  /** 保存或放弃后，焦点原来所在的按钮随操作条消失，改放到这里。 */
  returnTo: () => HTMLElement | null | undefined;
}) {
  const shown = form.changed.length > 0;
  const was = useRef(shown);
  useEffect(() => {
    if (was.current && !shown && document.activeElement === document.body)
      returnTo()?.focus({ preventScroll: true });
    was.current = shown;
  });
  if (!shown) return null;
  return (
    <InkDock
      label="未保存的设置"
      start={`${form.changed.length} 项改动`}
      alert={form.error}
      className="mt-auto pt-4"
      end={
        <Button size="sm" disabled={form.busy} onClick={onSave}>
          {form.busy ? '保存中…' : '保存'}
        </Button>
      }
    >
      <Button size="sm" variant="ghost" disabled={form.busy} onClick={form.discard}>
        放弃
      </Button>
    </InkDock>
  );
}

/** 少用的设置收在一行标题下面。里面有填错的内容时自动展开。 */
export function MoreSettings({
  title = '高级设置',
  invalid = false,
  children,
}: {
  title?: string;
  invalid?: boolean;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  if (invalid && !open) setOpen(true);
  return (
    <Collapsible
      open={open}
      onOpenChange={setOpen}
      render={<section />}
      className="cb-pane px-6 max-sm:px-5"
    >
      <CollapsibleTrigger className="-mx-3 flex min-h-16 w-[calc(100%+1.5rem)] cursor-pointer items-center justify-between gap-3 rounded-control px-3 text-left outline-none focus-visible:ring-3 focus-visible:ring-ring/40">
        <span className="text-control font-semibold">{title}</span>
        <ChevronDown
          className={cn(
            'size-4 shrink-0 text-muted-foreground transition-transform duration-200',
            open && 'rotate-180',
          )}
        />
      </CollapsibleTrigger>
      {/* 展开动画会裁掉超出的部分，两边留一点才放得下焦点框。 */}
      <CollapsibleContent className="-mx-1.5 px-1.5">
        <div className={cn('border-t border-[var(--cb-line)]', ROWS)}>{children}</div>
      </CollapsibleContent>
    </Collapsible>
  );
}

/** 设置项的一行：左边是名称，右边是控件。填错时说明的位置换成错误。 */
export function SettingRow({
  id,
  noteId = id && `${id}-note`,
  label,
  unit,
  hint,
  error,
  layout = 'inline',
  dim = false,
  children,
}: {
  /** 对应控件的 id。没有单个控件可以对应时不传。 */
  id?: string;
  /** 说明和错误的 id，供控件关联。 */
  noteId?: string;
  label: string;
  /** 单位只给读屏念，画面上写在输入框里。 */
  unit?: string;
  hint?: ReactNode;
  error?: string;
  /** inline：小控件，始终和名称同一行；field：固定宽度，手机上换行；wide：控件另起一行占满。 */
  layout?: 'inline' | 'field' | 'wide';
  dim?: boolean;
  children?: ReactNode;
}) {
  const Name = id ? 'label' : 'p';
  return (
    <div
      className={cn(
        'min-h-18 py-3.5',
        layout === 'inline' && 'flex items-center justify-between gap-6',
        layout === 'field' &&
          'grid content-center items-center gap-2.5 sm:grid-cols-[minmax(0,1fr)_20rem] sm:gap-8',
        layout === 'wide' && 'grid gap-3',
      )}
    >
      <div className={cn('min-w-0', dim && 'opacity-50')}>
        <Name htmlFor={id} className={cn('text-control font-semibold', id && 'cursor-pointer')}>
          {label}
          {unit && <span className="sr-only">（{unit}）</span>}
        </Name>
        {(error || hint) && (
          <p
            id={noteId}
            role={error ? 'alert' : undefined}
            className={cn(
              'mt-0.5 text-xs leading-relaxed text-pretty',
              error ? 'font-medium text-[var(--cb-down)]' : 'cb-faint',
            )}
          >
            {error || hint}
          </p>
        )}
      </div>
      {children}
    </div>
  );
}

const ROUTING_WEIGHTS = [
  ['baseWeightFactor', '基础权重'],
  ['valueScoreFactor', '价值分'],
  ['costWeight', '成本'],
  ['balanceWeight', '余额'],
  ['usageWeight', '使用频次'],
] as const;

const ROUTING_PRESETS = [
  { value: 'balanced', label: '均衡' },
  { value: 'stable', label: '稳定优先' },
  { value: 'cost', label: '成本优先' },
] as const;

function RoutingWeights({
  value,
  onChange,
  errorId,
}: {
  value: unknown;
  onChange: (value: unknown) => void;
  /** 有填错的权重时，错误说明的 id。 */
  errorId?: string;
}) {
  const weights = isRecord(value) ? value : {};
  const number = (key: string) => {
    const weight = weights[key];
    return typeof weight === 'number' ? weight : NaN;
  };
  const preset = resolveRoutingProfilePreset({
    baseWeightFactor: number('baseWeightFactor'),
    valueScoreFactor: number('valueScoreFactor'),
    costWeight: number('costWeight'),
    balanceWeight: number('balanceWeight'),
    usageWeight: number('usageWeight'),
  });
  return (
    <div className="grid gap-3">
      <Choice
        tiles
        label="全局路由权重"
        value={preset}
        options={[...ROUTING_PRESETS]}
        onChange={(next) => {
          const option = ROUTING_PRESETS.find((item) => item.value === next);
          if (option) onChange({ ...ROUTING_PROFILE_PRESETS[option.value] });
        }}
        className="auto-cols-fr grid-flow-col grid-cols-none"
      />
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
        {ROUTING_WEIGHTS.map(([key, label]) => (
          <label key={key} className="grid gap-1.5 text-xs text-muted-foreground">
            {label}
            <Input
              type="number"
              min={0}
              step="any"
              {...(errorId && !(number(key) >= 0) && { 'aria-invalid': true, 'aria-describedby': errorId })}
              value={Number.isNaN(number(key)) ? '' : number(key)}
              className="text-foreground"
              onChange={(event) =>
                onChange({
                  ...weights,
                  [key]: event.target.value === '' ? null : Number(event.target.value),
                })
              }
            />
          </label>
        ))}
      </div>
    </div>
  );
}

type Units = NonNullable<SettingsField['units']>;

/** 可以换单位的数字。草稿里始终是最小单位的数，填错的内容原样留着。 */
function UnitNumber({
  label,
  units,
  value,
  onChange,
  ...props
}: {
  id: string;
  label: string;
  units: Units;
  value: string;
  onChange: (value: string) => void;
}) {
  const base = (text: string, factor: number) =>
    text.trim() && Number.isFinite(Number(text))
      ? String(Number((Number(text) * factor).toFixed(6)))
      : text;
  const [typed, setTyped] = useState({ text: '', unit: units[0]! });
  // 草稿被放弃或换成服务器上的新值以后，刚才输入的内容就不算数了。
  const current = base(typed.text, typed.unit.factor) === value;
  const unit = current ? typed.unit : readUnit(units, value);
  const text = current ? typed.text : base(value, 1 / unit.factor);
  const update = (next: typeof typed) => {
    setTyped(next);
    onChange(base(next.text, next.unit.factor));
  };
  return (
    <div className="flex shrink-0 gap-2">
      <Input
        {...props}
        inputMode="decimal"
        autoComplete="off"
        className="w-20"
        value={text}
        onChange={(event) => update({ text: event.target.value, unit })}
      />
      <Select
        value={unit.label}
        onValueChange={(next) => {
          const picked = units.find((item) => item.label === next);
          if (picked) update({ text, unit: picked });
        }}
      >
        <SelectTrigger aria-label={`${label}的单位`} className="w-24">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {units.map((item) => (
            <SelectItem key={item.label} value={item.label}>
              {item.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}

type TagsProps = Pick<ComponentProps<typeof TagPicker>, 'label' | 'placeholder' | 'values' | 'onChange'>;

/** 显示到这一项时才读取模型名单。 */
function ModelTags(props: TagsProps) {
  const models = useDomainResource(['models'], (signal) =>
    api.getModelsMarketplace({ scope: 'known' }, { signal }),
  );
  return (
    <TagPicker
      {...props}
      available={models.data?.models.map((model) => model.name)}
      icon={(name) => <BrandAvatar model={name} size={14} />}
    />
  );
}

const BRANDS = new Map(getAllBrands().map((brand) => [brand.name, brand]));
const BRAND_NAMES = [...BRANDS.keys()];

function BrandTags(props: TagsProps) {
  return (
    <TagPicker
      {...props}
      available={BRAND_NAMES}
      // 只认识名单里的品牌，写别的不会生效。
      allowCustom={false}
      icon={(name) => <BrandAvatar brand={BRANDS.get(name)} model={name} size={14} />}
    />
  );
}

const strings = z.array(z.string()).catch([]);

/** 一个设置项的控件本身，不含名称。行和抽屉里的表单共用。 */
export function SettingControl({
  id,
  field,
  form,
}: {
  id: string;
  field: SettingsField;
  form: SettingsForm;
}) {
  const [confirming, setConfirming] = useState(false);
  const [made, setMade] = useState('');
  const value = form.draft[field.key];
  const text = String(value ?? '');
  const error = form.errorOf(field.key);
  const set = (next: unknown) => form.set(field.key, next);
  const described = {
    id,
    'aria-invalid': error ? true : undefined,
    'aria-describedby': error || field.hint ? `${id}-note` : undefined,
  };

  if (field.options)
    return (
      <Choice
        tiles
        label={field.label}
        value={text}
        options={field.options}
        onChange={set}
        className="auto-cols-fr grid-flow-col grid-cols-none"
      />
    );
  switch (field.kind) {
    case 'boolean':
      return (
        <>
          <Switch
            id={id}
            checked={value === true}
            onCheckedChange={(next) => (next && field.confirm ? setConfirming(true) : set(next))}
          />
          {field.confirm && (
            <AlertDialog open={confirming} onOpenChange={setConfirming}>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>{field.confirm.title}</AlertDialogTitle>
                  <AlertDialogDescription>{field.confirm.description}</AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>取消</AlertDialogCancel>
                  <AlertDialogAction
                    onClick={() => {
                      set(true);
                      setConfirming(false);
                    }}
                  >
                    {field.confirm.label}
                  </AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          )}
        </>
      );
    case 'number':
      if (field.units)
        return (
          <UnitNumber
            {...described}
            label={field.label}
            units={field.units}
            value={text}
            onChange={set}
          />
        );
      return (
        <div className="relative w-36 shrink-0">
          {/* 用文字输入框：滚轮不会误改数字，填错的内容也能看见。 */}
          <Input
            {...described}
            inputMode={field.decimal ? 'decimal' : 'numeric'}
            autoComplete="off"
            className={cn(field.unit && text && 'pr-13')}
            placeholder={field.zero ?? field.placeholder}
            value={text}
            onChange={(event) => set(event.target.value)}
          />
          {field.unit && text && (
            <span
              aria-hidden="true"
              className="pointer-events-none absolute inset-y-0 right-4 flex items-center text-xs text-muted-foreground"
            >
              {field.unit}
            </span>
          )}
        </div>
      );
    case 'cron':
      return <CronField {...described} label={field.label} value={text} onChange={set} />;
    case 'weights':
      return <RoutingWeights value={value} onChange={set} errorId={error && `${id}-note`} />;
    case 'models':
    case 'brands': {
      const Tags = field.kind === 'models' ? ModelTags : BrandTags;
      return (
        <Tags
          label={field.label}
          placeholder={field.placeholder}
          values={strings.parse(value)}
          onChange={set}
        />
      );
    }
    case 'list':
      return (
        <Textarea
          {...described}
          placeholder={field.placeholder}
          value={text}
          onChange={(event) => set(event.target.value)}
          className="max-h-80"
        />
      );
    case 'secret': {
      const masked = form.masked(field.key);
      const clearing = value === CLEARED;
      // 随机生成的内容要看得见才能抄走，保存后只剩掩码。
      const generated = !!text && text === made;
      return (
        <div className="grid gap-2">
          <div className="flex items-center gap-2">
            <Input
              {...described}
              type={generated ? 'text' : 'password'}
              autoComplete="new-password"
              disabled={clearing}
              placeholder={clearing ? '保存后清除' : masked || field.placeholder}
              value={text}
              onChange={(event) => set(event.target.value)}
            />
            {generated && (
              <Button
                size="icon-sm"
                variant="ghost"
                aria-label={`复制${field.label}`}
                onClick={() => void copyText(text)}
              >
                <Copy />
              </Button>
            )}
            {field.generate && !generated && (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  const next = field.generate?.() ?? '';
                  setMade(next);
                  set(next);
                }}
              >
                生成
              </Button>
            )}
            {/* 必须填写的内容不能清除，否则保存不了。 */}
            {masked && !field.required && !field.generate && (
              <Button
                size="sm"
                variant="ghost"
                aria-label={`${clearing ? '撤销清除' : '清除'}${field.label}`}
                onClick={() => set(clearing ? '' : CLEARED)}
              >
                {clearing ? '撤销' : '清除'}
              </Button>
            )}
          </div>
          {generated && <p className="cb-faint text-xs">保存后不再完整显示，请先复制</p>}
        </div>
      );
    }
    default:
      return (
        <Input
          {...described}
          autoComplete="off"
          placeholder={field.placeholder}
          value={text}
          onChange={(event) => set(event.target.value)}
        />
      );
  }
}

const INLINE = new Set<SettingsField['kind']>(['boolean', 'number']);
const WIDE = new Set<SettingsField['kind']>(['list', 'models', 'brands', 'weights']);

export function FieldRow({
  field,
  form,
  hint,
  action,
}: {
  field: SettingsField;
  form: SettingsForm;
  /** 随当前状态变化的说明，优先于字段自带的。 */
  hint?: ReactNode;
  /** 跟在输入框后面的按钮，例如“测试”。 */
  action?: ReactNode;
}) {
  const id = useId();
  const control = <SettingControl id={id} field={field} form={form} />;
  // 选项、模型名单这类控件由好几个按钮组成，名称写在控件自己的 aria-label 里。
  const single = !field.options && !['models', 'brands', 'weights'].includes(field.kind ?? '');
  return (
    <div onBlur={() => form.touch(field.key)}>
      <SettingRow
        id={single ? id : undefined}
        noteId={`${id}-note`}
        label={field.label}
        unit={field.unit}
        hint={hint ?? field.options?.find(({ value }) => value === form.draft[field.key])?.hint ?? field.hint}
        error={form.errorOf(field.key)}
        layout={INLINE.has(field.kind) ? 'inline' : WIDE.has(field.kind) ? 'wide' : 'field'}
      >
        {action ? (
          <div className="flex items-center gap-2">
            <div className="min-w-0 flex-1">{control}</div>
            {action}
          </div>
        ) : (
          control
        )}
      </SettingRow>
    </div>
  );
}
