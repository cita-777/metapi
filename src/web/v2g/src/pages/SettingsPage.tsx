import { useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { ErrorText } from '@/components/shared/ErrorText';
import { LineLamp } from '@/components/shared/Lamps';
import { PageHeading } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/controls';
import { cn } from '@/lib/utils';
import { useIsMobile } from '../../../components/useIsMobile';
import { ResourceFeedback } from './management/ResourceFeedback';
import { AdminTokenRow, IpAllowlistRow } from './operations/AccessRows';
import { DatabasePanel } from './operations/DatabasePanel';
import { MaintenancePanel } from './operations/MaintenancePanel';
import {
  SETTINGS_FIELDS,
  SETTINGS_SECTIONS,
  fieldsOf,
  sectionFromHash,
  type SettingsSection,
} from './operations/settingsCatalog';
import { useSettingsForm, type SettingsField, type SettingsForm } from './operations/settingsForm';
import { FieldRow, MoreSettings, SaveDock, SettingsGroup } from './operations/SettingsRows';
import { PayloadRulesRow } from './operations/PayloadRulesRow';
import { SystemProxyRow } from './operations/SystemProxyRow';
import { UpdateCenterPanel } from './operations/UpdateCenterPanel';
import { api, useOperationsAction, useRuntimeSettings } from './operations/useOperations';

/** 左侧导航加正文需要这么宽，再窄就把导航放到正文上方。 */
const STACKED_BELOW = 1279;

export default function SettingsPage() {
  // 当前分区写在地址里，其他页面可以直接链接过来，刷新后也停在原处。
  const { hash } = useLocation();
  const navigate = useNavigate();
  const section = sectionFromHash(hash);
  const stacked = useIsMobile(STACKED_BELOW);
  const resource = useRuntimeSettings();
  // 所有分区共用一份草稿，来回切换不会丢掉还没保存的修改。
  const form = useSettingsForm(resource, SETTINGS_FIELDS);
  const { settings } = form;
  const content = useRef<HTMLDivElement>(null);
  /** 要停到哪个分区里填错的那一项。 */
  const [jump, setJump] = useState('');
  const open = (id: string) => void navigate({ hash: id }, { replace: true });

  useEffect(() => {
    // 换分区要等地址更新，内容出来以后才有可以停的地方。
    if (jump !== section.id) return;
    setJump('');
    content.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [jump, section.id]);

  const save = async () => {
    if (await form.save()) return;
    const broken = SETTINGS_SECTIONS.find((item) =>
      fieldsOf(item).some((field) => form.errors.has(field.key)),
    );
    if (!broken) return;
    if (broken.id !== section.id) open(broken.id);
    setJump(broken.id);
  };

  return (
    <div className="space-y-5">
      <PageHeading title="系统设置" />
      <ResourceFeedback
        loading={resource.loading}
        error={resource.error}
        retry={() => void resource.reload()}
      />
      <Tabs
        orientation={stacked ? 'horizontal' : 'vertical'}
        value={section.id}
        onValueChange={(value) => open(String(value))}
        className={cn(
          stacked ? 'gap-5' : 'grid grid-cols-[12.5rem_minmax(0,56rem)] items-start gap-10',
        )}
      >
        <TabsList
          variant={stacked ? 'default' : 'rail'}
          aria-label="设置分区"
          className={cn(!stacked && 'sticky top-(--shell-top) w-full')}
        >
          {SETTINGS_SECTIONS.map((item) => (
            <TabsTrigger key={item.id} value={item.id}>
              {!stacked && <item.icon />}
              {item.label}
              <SectionLamp section={item} form={form} />
            </TabsTrigger>
          ))}
        </TabsList>
        {/* 内容不满一屏时也撑到底部，保存条始终在同一个位置。 */}
        <div ref={content} className={cn('flex min-w-0 flex-col', stacked ? 'min-h-[calc(100svh-15rem)]' : 'min-h-[calc(100svh-14rem)]')}>
          {settings && settings.pendingFields.length > 0 && (
            <PendingSettings fields={settings.pendingFields} />
          )}
          {SETTINGS_SECTIONS.map((item) => (
            <TabsContent key={item.id} value={item.id} className="flex-none space-y-4">
              {settings && <SectionContent section={item} form={form} />}
            </TabsContent>
          ))}
          <SaveDock
            form={form}
            onSave={() => void save()}
            returnTo={() => content.current?.querySelector<HTMLElement>('[role="tabpanel"]:not([hidden])')}
          />
        </div>
      </Tabs>
    </div>
  );
}

/** 分区里有没保存的改动亮琥珀灯，有填错的内容亮红灯。 */
function SectionLamp({ section, form }: { section: SettingsSection; form: SettingsForm }) {
  const fields = fieldsOf(section);
  const invalid = fields.some((field) => form.errorOf(field.key));
  if (!invalid && !fields.some((field) => form.changed.includes(field))) return null;
  return (
    <span className="ml-auto flex">
      <LineLamp state={invalid ? 'error' : 'warn'} />
      <span className="sr-only">{invalid ? '，有内容填错了' : '，有改动没有保存'}</span>
    </span>
  );
}

function SectionContent({ section, form }: { section: SettingsSection; form: SettingsForm }) {
  if (section.id === 'update-center') return <UpdateCenterPanel />;
  if (section.id === 'database') return <DatabasePanel />;
  if (section.id === 'maintenance') return <MaintenancePanel />;
  const row = (field: SettingsField) => {
    const Row = CUSTOM_ROWS[field.key] ?? FieldRow;
    return <Row key={field.key} field={field} form={form} />;
  };
  const more = section.more ?? [];
  return (
    <>
      {section.id === 'schedule' && <ServerTimeZone zone={form.settings?.serverTimeZone} />}
      {section.groups.map((fields, index) => {
        const shown = fields.filter((field) => form.visible.includes(field));
        const token = section.id === 'access' && index === 0;
        if (shown.length === 0) return null;
        return (
          <SettingsGroup key={fields[0]!.key}>
            {token && <AdminTokenRow />}
            {shown.map(row)}
          </SettingsGroup>
        );
      })}
      {more.length > 0 && (
        <MoreSettings invalid={more.some((field) => form.errorOf(field.key))}>
          {more.map(row)}
        </MoreSettings>
      )}
    </>
  );
}

/** 有自己的按钮，或者说明随当前内容变化的字段。 */
const CUSTOM_ROWS: Partial<Record<SettingsField['key'], typeof SystemProxyRow>> = {
  systemProxyUrl: SystemProxyRow,
  adminIpAllowlist: IpAllowlistRow,
  payloadRules: PayloadRulesRow,
};

/** 服务器和浏览器在同一时区时，填的就是当地时间，不用再说明。 */
function ServerTimeZone({ zone }: { zone?: string }) {
  if (!zone || zone === Intl.DateTimeFormat().resolvedOptions().timeZone) return null;
  return (
    <p className="cb-faint px-1 text-xs">
      按服务器时区执行：<span translate="no">{zone}</span>
    </p>
  );
}

const LABELS = new Map<string, string>(SETTINGS_FIELDS.map(({ key, label }) => [key, label]));

function PendingSettings({ fields }: { fields: string[] }) {
  const action = useOperationsAction();
  return (
    <div className="cb-pane mb-4 flex flex-wrap items-center gap-x-4 gap-y-3 px-6 py-4 max-sm:px-5">
      <LineLamp state="warn" />
      <div className="min-w-0 flex-1 basis-56">
        <p className="text-control font-semibold">有设置还没有生效</p>
        <p className={cn('mt-0.5 text-xs', action.error ? 'text-[var(--cb-down)]' : 'cb-faint')}>
          {action.error ? (
            <ErrorText error={action.error} expandable />
          ) : (
            fields.map((key) => LABELS.get(key) ?? key).join('、')
          )}
        </p>
      </div>
      <Button
        size="sm"
        variant="secondary"
        disabled={action.busy}
        onClick={() => void action.run(api.settings.applyPending)}
      >
        重新应用
      </Button>
    </div>
  );
}
