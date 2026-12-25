import type { ManagedRoute, MarketplaceModel } from '../../../../api';
import { matchesTokenRouteModelPattern } from '../../../../../shared/tokenRoutePatterns';
import { Input } from '@/components/ui/controls';
import { Textarea } from '@/components/ui/primitives';
import { Choice, Field, FormSection, Toggle } from '@/components/shared/ManagementUi';
import { RawRecord } from '@/components/shared/Specs';
import type { ConversationOptions } from './useConversation';

/** 数值按输入的文字保存，留空时不随请求发送。 */
export interface RequestSettings {
  system: string;
  protocol: ConversationOptions['protocol'];
  stream: boolean;
  temperature: string;
  maxTokens: string;
  topP: string;
  seed: string;
  frequencyPenalty: string;
  presencePenalty: string;
}

export const DEFAULT_SETTINGS: RequestSettings = {
  system: '',
  protocol: 'openai',
  stream: true,
  temperature: '',
  maxTokens: '',
  topP: '',
  seed: '',
  frequencyPenalty: '',
  presencePenalty: '',
};

/** 用哪把密钥的权限请求，或者固定走哪条通道。两者只能选一个。 */
export interface RequestAccess {
  downstreamKeyId?: number;
  forcedChannelId?: number;
}

/** 选好的密钥或通道现在还能不能用。换了模型后，之前指定的通道不一定还在；选项没有读到时先保留。 */
export function usableAccess(
  access: RequestAccess,
  { keys, channels }: AccessChoices,
  loaded: boolean,
): RequestAccess {
  if (!loaded) return access;
  const gone = (id: number | undefined, items: readonly { id: number }[]) =>
    id !== undefined && !items.some((item) => item.id === id);
  return gone(access.forcedChannelId, channels) || gone(access.downstreamKeyId, keys) ? {} : access;
}

export interface AccessChoices {
  keys: readonly { id: number; name: string }[];
  channels: readonly { id: number; label: string }[];
}

type NumberKey =
  'temperature' | 'maxTokens' | 'topP' | 'seed' | 'frequencyPenalty' | 'presencePenalty';
interface NumberField {
  key: NumberKey;
  label: string;
  min?: number;
  max?: number;
  step?: number;
  /** 只有这些协议支持，不写就是都支持。 */
  protocols?: readonly RequestSettings['protocol'][];
}

const MAIN_NUMBERS: readonly NumberField[] = [
  { key: 'temperature', label: '采样温度', min: 0, max: 2, step: 0.1 },
  { key: 'maxTokens', label: '最大输出 Token', min: 1 },
];
const MORE_NUMBERS: readonly NumberField[] = [
  { key: 'topP', label: '核采样概率', min: 0, max: 1, step: 0.05 },
  {
    key: 'seed',
    label: '随机种子',
    protocols: ['openai', 'responses', 'gemini'],
  },
  {
    key: 'frequencyPenalty',
    label: '频率惩罚',
    min: -2,
    max: 2,
    step: 0.1,
    protocols: ['openai'],
  },
  {
    key: 'presencePenalty',
    label: '存在惩罚',
    min: -2,
    max: 2,
    step: 0.1,
    protocols: ['openai'],
  },
];

export function conversationOptions(
  model: string,
  settings: RequestSettings,
  access: RequestAccess,
): ConversationOptions {
  const numbers = Object.fromEntries(
    [...MAIN_NUMBERS, ...MORE_NUMBERS].flatMap(({ key }) =>
      settings[key].trim() === '' ? [] : [[key, Number(settings[key])]],
    ),
  ) as Partial<Record<NumberKey, number>>;
  return {
    model,
    system: settings.system,
    protocol: settings.protocol,
    stream: settings.stream,
    ...numbers,
    ...access,
  };
}

/** 能处理这个模型的通道。别的路由里的通道选了也用不上，不列出来。 */
export function channelsFor(
  modelName: string,
  models: readonly MarketplaceModel[],
  routes: readonly ManagedRoute[],
): AccessChoices['channels'] {
  const routeIds = models.find((model) => model.name === modelName)?.routeIds ?? [];
  if (!modelName.trim()) return [];
  const matched = routes.filter(
    (route) =>
      route.enabled &&
      (routeIds.includes(route.id) ||
        route.displayName === modelName ||
        matchesTokenRouteModelPattern(modelName, route.modelPattern)),
  );
  const channels = [
    ...new Map(
      matched.flatMap((route) => route.channels).map((channel) => [channel.id, channel]),
    ).values(),
  ].sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0));
  // 只有一层时不写优先级。
  const layered = new Set(channels.map((channel) => channel.priority ?? 0)).size > 1;
  return channels.map((channel) => {
    const account = channel.account.username ?? '';
    const parts = [
      layered ? `P${channel.priority ?? 0}` : '',
      account.startsWith(channel.site.name) ? '' : channel.site.name,
      account,
      channel.routeUnit?.name ?? channel.token?.name ?? '',
      channel.sourceModel && channel.sourceModel !== modelName ? channel.sourceModel : '',
    ];
    return { id: channel.id, label: parts.filter(Boolean).join(' ') };
  });
}

export function AccessFields({
  access,
  onChange,
  keys,
  channels,
}: AccessChoices & {
  access: RequestAccess;
  onChange: (access: RequestAccess) => void;
}) {
  return (
    <>
      {keys.length > 0 && (
        <Field label="下游密钥">
          <Choice
            label="下游密钥"
            value={String(access.downstreamKeyId ?? 'none')}
            onChange={(id) => onChange(id === 'none' ? {} : { downstreamKeyId: Number(id) })}
            options={[
              { value: 'none', label: '不使用' },
              ...keys.map((key) => ({
                value: String(key.id),
                label: key.name,
                translate: false,
              })),
            ]}
          />
        </Field>
      )}
      {channels.length > 0 && (
        <Field label="指定通道">
          <Choice
            label="指定通道"
            value={String(access.forcedChannelId ?? 'none')}
            onChange={(id) => onChange(id === 'none' ? {} : { forcedChannelId: Number(id) })}
            options={[
              { value: 'none', label: '按路由选择' },
              ...channels.map((channel) => ({
                value: String(channel.id),
                label: channel.label,
                translate: false,
              })),
            ]}
          />
        </Field>
      )}
    </>
  );
}

export function RequestOptions({
  settings,
  onChange,
  access,
  onAccessChange,
  request,
  ...choices
}: AccessChoices & {
  settings: RequestSettings;
  onChange: (settings: RequestSettings) => void;
  access: RequestAccess;
  onAccessChange: (access: RequestAccess) => void;
  /** 按当前参数实际会发送的请求。 */
  request: unknown;
}) {
  const set = (patch: Partial<RequestSettings>) => onChange({ ...settings, ...patch });
  const numbers = (fields: readonly NumberField[]) => (
    <div className="grid grid-cols-2 gap-x-3 gap-y-5">
      {fields
        .filter((field) => !field.protocols || field.protocols.includes(settings.protocol))
        .map(({ key, label, min, max, step }) => (
          <Field key={key} label={label}>
            <Input
              type="number"
              min={min}
              max={max}
              step={step}
              placeholder="默认"
              value={settings[key]}
              onChange={(event) => set({ [key]: event.target.value })}
            />
          </Field>
        ))}
    </div>
  );
  return (
    <div className="space-y-5">
      <Field label="系统提示词">
        <Textarea
          rows={3}
          placeholder="例如：你是一位简洁、可靠的助手"
          value={settings.system}
          onChange={(event) => set({ system: event.target.value })}
        />
      </Field>
      {numbers(MAIN_NUMBERS)}
      <Toggle label="流式输出" checked={settings.stream} onChange={(stream) => set({ stream })} />
      <FormSection title="高级设置">
        <Field label="协议">
          <Choice
            label="协议"
            value={settings.protocol}
            onChange={(value) => set({ protocol: value as RequestSettings['protocol'] })}
            options={[
              { value: 'openai', label: 'OpenAI Chat' },
              { value: 'responses', label: 'OpenAI Responses' },
              { value: 'claude', label: 'Anthropic Messages' },
              { value: 'gemini', label: 'Gemini' },
            ]}
          />
        </Field>
        {numbers(MORE_NUMBERS)}
        <AccessFields access={access} onChange={onAccessChange} {...choices} />
      </FormSection>
      <FormSection title="请求内容">
        <RawRecord name="请求内容" value={request} />
      </FormSection>
    </div>
  );
}
