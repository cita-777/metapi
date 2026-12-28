import { useId, useRef, useState } from 'react';
import { Drawers } from '@/components/shared/Drawers';
import { ErrorText } from '@/components/shared/ErrorText';
import { LampStatus } from '@/components/shared/Lamps';
import { PageHeading } from '@/components/shared/ManagementUi';
import { Switch } from '@/components/ui/controls';
import type { RuntimeSettingsView } from '../../../domain/operationsContracts';
import { ResourceFeedback } from './management/ResourceFeedback';
import { ChannelEditor } from './notifications/ChannelEditor';
import {
  NOTIFICATION_CHANNELS,
  RULE_FIELDS,
  type NotificationChannel,
} from './notifications/channels';
import { useSettingsForm, type SettingsForm } from './operations/settingsForm';
import { SaveDock, SettingControl } from './operations/SettingsRows';
import { api, useOperationsAction, useRuntimeSettings } from './operations/useOperations';

const RULES = Object.fromEntries(RULE_FIELDS.map((field) => [field.key, field]));

export default function NotificationsPage() {
  const resource = useRuntimeSettings();
  const settings = resource.data;
  const [editing, setEditing] = useState<NotificationChannel | null>(null);
  const silent =
    settings?.notifyEnabled &&
    !NOTIFICATION_CHANNELS.some((channel) => settings[channel.enabled] && channel.target(settings));
  return (
    <div className="flex min-h-[calc(100svh-10rem)] flex-col gap-5">
      <PageHeading title="通知设置" action={settings && <MasterSwitch settings={settings} />} />
      <ResourceFeedback
        loading={resource.loading}
        error={resource.error}
        retry={() => void resource.reload()}
      />
      {settings && (
        <section aria-label="发到哪里" className="space-y-2.5">
          <div className="flex min-h-5 flex-wrap items-center justify-between gap-x-4 px-1">
            <h2 className="cb-muted text-control font-semibold">发到哪里</h2>
            {silent && (
              <p className="cb-muted text-xs">
                <LampStatus state="warn">还没有打开任何渠道，通知发不出去</LampStatus>
              </p>
            )}
          </div>
          <ul className="grid grid-cols-2 gap-3.5 md:grid-cols-3 xl:grid-cols-5">
            {NOTIFICATION_CHANNELS.map((channel) => (
              <li key={channel.id} className="min-w-0">
                <ChannelCard
                  channel={channel}
                  settings={settings}
                  onOpen={() => setEditing(channel)}
                />
              </li>
            ))}
          </ul>
        </section>
      )}
      {settings?.notifyEnabled && <Rules resource={resource} />}
      <Drawers>
        {editing && <ChannelEditor channel={editing} resource={resource} onClose={() => setEditing(null)} />}
      </Drawers>
    </div>
  );
}

function MasterSwitch({ settings }: { settings: RuntimeSettingsView }) {
  const id = useId();
  const action = useOperationsAction();
  return (
    <div className="flex items-center gap-3">
      <label htmlFor={id} className="cursor-pointer text-control font-semibold">
        自动发送
      </label>
      <Switch
        id={id}
        checked={settings.notifyEnabled}
        disabled={action.busy}
        onCheckedChange={(notifyEnabled) =>
          void action.run(
            (options) => api.updateOperationsSettings({ notifyEnabled }, options),
            ['settings'],
            notifyEnabled ? '已开启自动发送' : '已关闭自动发送',
          )
        }
      />
    </div>
  );
}

/** 填好的渠道是一张卡片，没填完的是一个空插槽。 */
function ChannelCard({
  channel,
  settings,
  onOpen,
}: {
  channel: NotificationChannel;
  settings: RuntimeSettingsView;
  onOpen: () => void;
}) {
  const action = useOperationsAction();
  const on = settings[channel.enabled];
  const target = channel.target(settings);
  const icon = <channel.icon aria-hidden="true" className="size-6 shrink-0" strokeWidth={1.75} />;
  // 有几个渠道默认就是打开的，没填地址之前并不会发送，所以只看填没填。
  if (!target)
    return (
      <button
        type="button"
        onClick={onOpen}
        className="cb-socket flex h-36 w-full cursor-pointer flex-col items-start justify-between rounded-[22px]! p-5 text-left text-(--cb-muted) outline-none focus-visible:ring-3 focus-visible:ring-ring/40 max-sm:h-32 max-sm:p-4"
      >
        {icon}
        <span>
          <span className="block text-base font-semibold">{channel.title}</span>
          <span className="cb-faint mt-0.5 block text-xs">未设置</span>
        </span>
      </button>
    );
  return (
    <article className="cb-pane cb-card flex h-36 flex-col justify-between p-5 max-sm:h-32 max-sm:p-4">
      <div className="flex items-start justify-between gap-3">
        <span data-dim={!on}>{icon}</span>
        <Switch
          aria-label={`启用 ${channel.title}`}
          checked={on}
          disabled={action.busy}
          onCheckedChange={(next) =>
            void action.run(
              (options) => api.updateOperationsSettings({ [channel.enabled]: next }, options),
              ['settings'],
              next ? `已启用 ${channel.title}` : `已停用 ${channel.title}`,
            )
          }
        />
      </div>
      <div className="min-w-0" data-dim={!on}>
        <button data-line-main type="button" onClick={onOpen} className="text-base font-semibold">
          {channel.title}
        </button>
        <p title={target} translate="no" className="cb-faint mt-0.5 truncate text-xs">
          {target}
        </p>
      </div>
      {action.error && (
        <p role="alert" className="absolute inset-x-5 bottom-1 truncate text-xs text-[var(--cb-down)]">
          <ErrorText error={action.error} />
        </p>
      )}
    </article>
  );
}

function Rules({ resource }: { resource: ReturnType<typeof useRuntimeSettings> }) {
  const form = useSettingsForm(resource, RULE_FIELDS);
  const section = useRef<HTMLElement>(null);
  return (
    <>
      <section ref={section} tabIndex={-1} aria-label="什么时候发" className="space-y-2.5 outline-none">
        <h2 className="cb-muted px-1 text-control font-semibold">什么时候发</h2>
        <div className="cb-pane grid divide-[var(--cb-line)] px-6 max-lg:divide-y max-sm:px-5 lg:grid-cols-[1fr_1.35fr_1.35fr] lg:divide-x lg:px-0 lg:*:px-6">
          <Rule form={form} fields={['notifyErrors']} />
          <Rule form={form} fields={['notifyBalance', 'notifyBalanceThresholdUsd']} />
          <Rule form={form} fields={['notifyCooldownSec']} />
        </div>
      </section>
      <SaveDock form={form} onSave={() => void form.save()} returnTo={() => section.current} />
    </>
  );
}

/** 一条规则：名称、数值和开关都在同一行。 */
function Rule({ form, fields }: { form: SettingsForm; fields: string[] }) {
  const id = useId();
  const shown = fields
    .map((key) => RULES[key]!)
    .filter((field) => form.visible.includes(field));
  const error = shown.map((field) => form.errorOf(field.key)).find(Boolean);
  // 数值在前、开关在最右，和其他行对齐。
  const controls = [...shown].reverse();
  return (
    <div className="flex min-h-18 items-center gap-3 py-3.5">
      <div className="min-w-0 flex-1">
        <label htmlFor={`${id}-${fields[0]}`} className="cursor-pointer text-control font-semibold">
          {shown[0]!.label}
        </label>
        {error && (
          <p role="alert" className="mt-0.5 text-xs font-medium text-[var(--cb-down)]">
            {error}
          </p>
        )}
      </div>
      {controls.map((field) => (
        <div key={field.key} className="flex shrink-0 items-center" onBlur={() => form.touch(field.key)}>
          <SettingControl id={`${id}-${field.key}`} field={field} form={form} />
        </div>
      ))}
    </div>
  );
}
