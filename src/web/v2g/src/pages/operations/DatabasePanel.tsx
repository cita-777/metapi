import { useId, useState, type ReactNode } from 'react';
import { z } from 'zod';
import { EnumLabel } from '@/components/shared/EnumLabel';
import { LampStatus, LineLamp } from '@/components/shared/Lamps';
import { Choice, Field } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { Input, Switch } from '@/components/ui/controls';
import { useDomainResource } from '@/app/domainResources';
import { formatInteger } from '../../../../domain/displayFormat';
import { enumLabelText, enumOptions, resolveEnumLabel } from '../../../../domain/enumLabels';
import { parseContract } from '../../../../domain/operationsContracts';
import { useI18n } from '../../../../i18n';
import { isRecord } from '../../../../valueHelpers';
import { ResourceFeedback } from '../management/ResourceFeedback';
import {
  DEFAULT_PORTS,
  EMPTY_ADDRESS,
  connectionOf,
  readConnection,
  type DatabaseAddress,
  type Dialect,
} from './databaseTarget';
import { ConfirmAction } from './OperationsUi';
import { MoreSettings, SettingRow } from './SettingsRows';
import { api, useOperationsAction } from './useOperations';

const databaseSchema = z.object({ dialect: z.string(), connection: z.string(), ssl: z.boolean() });
const databaseStateSchema = z.object({
  success: z.boolean(),
  active: databaseSchema,
  saved: databaseSchema.nullable(),
  restartRequired: z.boolean(),
});
const EXAMPLES = {
  sqlite: '/app/data/hub.db',
  mysql: 'mysql://用户名:密码@主机:3306/数据库名',
  postgres: 'postgres://用户名:密码@主机:5432/数据库名',
};
type Step = 'test' | 'migrate' | 'save';

const migratedSchema = z.object({ rows: z.record(z.string(), z.number()) });
const MIGRATED = [
  ['sites', '个站点'],
  ['accounts', '个连接'],
  ['accountTokens', '个令牌'],
  ['tokenRoutes', '条路由'],
  ['routeChannels', '条通道'],
  ['settings', '项设置'],
] as const;

/** 复制了多少内容，用来和原来的数量核对。 */
function migratedText(result: unknown): string {
  const parsed = migratedSchema.safeParse(result);
  if (!parsed.success) return '';
  const { rows } = parsed.data;
  return `已复制 ${MIGRATED.map(([key, name]) => `${formatInteger(rows[key] ?? 0)} ${name}`).join('、')}`;
}

export function DatabasePanel() {
  const { t } = useI18n();
  const id = useId();
  const resource = useDomainResource(['settings'], async (signal) =>
    parseContract(
      databaseStateSchema,
      await api.getRuntimeDatabaseConfig({ signal }),
      '服务器返回的数据库配置格式不正确，请刷新页面',
    ),
  );
  const action = useOperationsAction();
  const [form, setForm] = useState({
    dialect: 'postgres' as Dialect,
    /** 直接填写的连接地址或文件路径。 */
    text: '',
    address: EMPTY_ADDRESS,
    whole: false,
    ssl: false,
  });
  const [overwrite, setOverwrite] = useState(false);
  const [done, setDone] = useState<readonly Step[]>([]);
  const [migrated, setMigrated] = useState('');
  const { dialect, ssl } = form;
  const change = (next: Partial<typeof form>) => {
    setForm((current) => ({ ...current, ...next }));
    // 换了目标，前面几步都要重做。
    setDone([]);
    setMigrated('');
  };
  const target = {
    dialect,
    connectionString:
      dialect === 'sqlite' || form.whole ? form.text.trim() : connectionOf(dialect, form.address),
    ssl,
  };
  // 粘贴一整个连接地址时，类型、主机和密码都从里面读出来。
  const paste = (text: string): boolean => {
    const read = readConnection(text);
    if (!read) return false;
    change({
      dialect: read.dialect,
      ssl: read.ssl,
      address: read.address,
      text: text.trim(),
      whole: read.extra,
    });
    return true;
  };
  const switchForm = () => {
    if (form.whole) {
      const read = readConnection(form.text);
      change({ whole: false, address: read?.address ?? form.address });
    } else change({ whole: true, text: target.connectionString });
  };
  const run = async (step: Step, operation: Parameters<typeof action.run>[0], message?: string) => {
    const result = await action.run(operation, step === 'save' ? ['settings'] : [], message);
    if (!isRecord(result) || result.success !== true) return;
    setDone((steps) => [...steps, step]);
    if (step === 'migrate') setMigrated(migratedText(result));
  };
  const name = enumLabelText(resolveEnumLabel('databaseDialect', dialect), t);
  const blocked = action.busy || !target.connectionString;
  const state = resource.data;
  return (
    <>
      <ResourceFeedback
        loading={resource.loading}
        error={resource.error}
        retry={() => void resource.reload()}
      />
      {state && (
        <section aria-label="正在使用的数据库" className="cb-ocean cb-ink p-7 max-sm:p-6">
          <p className="text-[2.5rem] leading-none font-semibold tracking-[-0.04em] max-sm:text-[2rem]">
            <EnumLabel kind="databaseDialect" value={state.active.dialect} />
          </p>
          <p className="cb-muted mt-4 text-xs leading-relaxed break-all">
            {/* 没有指定文件时，服务器只返回一个英文占位。 */}
            {state.active.connection === '(default sqlite path)' ? (
              '默认数据文件'
            ) : (
              <span translate="no">{state.active.connection}</span>
            )}
            {state.active.ssl && <span className="ml-3">SSL</span>}
          </p>
          {state.restartRequired && state.saved && (
            <p className="cb-muted mt-2 text-xs leading-relaxed break-all">
              <LampStatus state="warn">
                重启后改用 <EnumLabel kind="databaseDialect" value={state.saved.dialect} />{' '}
                <span translate="no">{state.saved.connection}</span>
              </LampStatus>
            </p>
          )}
        </section>
      )}
      {/* 默认的 SQLite 就够个人使用，更换步骤收起来。 */}
      <MoreSettings title="更换数据库">
        <SettingRow label="数据库类型" layout="field">
          <Choice
            tiles
            label="数据库类型"
            value={dialect}
            onChange={(next) => {
              if (next === 'sqlite' || next === 'mysql' || next === 'postgres')
                change({ dialect: next, text: '' });
            }}
            options={enumOptions('databaseDialect', ['postgres', 'mysql', 'sqlite'])}
            className="auto-cols-fr grid-flow-col grid-cols-none"
          />
        </SettingRow>
        {dialect === 'sqlite' || form.whole ? (
          <SettingRow
            id={`${id}-connection`}
            label={dialect === 'sqlite' ? '数据库文件路径' : '连接地址'}
            layout="wide"
          >
            {/* 连接地址里有密码，输入时遮住；格式写在占位文字里。 */}
            <Input
              id={`${id}-connection`}
              type={dialect === 'sqlite' ? 'text' : 'password'}
              autoComplete="new-password"
              placeholder={EXAMPLES[dialect]}
              value={form.text}
              onChange={(event) => change({ text: event.target.value })}
              onPaste={(event) => {
                const read = readConnection(event.clipboardData.getData('text'));
                if (read) change({ dialect: read.dialect, ssl: read.ssl });
              }}
            />
            {dialect !== 'sqlite' && <SwitchForm onClick={switchForm}>分开填写</SwitchForm>}
          </SettingRow>
        ) : (
          <AddressFields
            dialect={dialect}
            address={form.address}
            onChange={(address) => change({ address })}
            onPaste={paste}
          >
            <SwitchForm onClick={switchForm}>直接填连接地址</SwitchForm>
          </AddressFields>
        )}
        {dialect !== 'sqlite' && (
          <SettingRow id={`${id}-ssl`} label="使用 SSL 连接">
            <Switch
              id={`${id}-ssl`}
              checked={ssl}
              onCheckedChange={(next) => change({ ssl: next })}
            />
          </SettingRow>
        )}
        <SettingRow id={`${id}-overwrite`} label="目标数据库有数据时先清空">
          <Switch id={`${id}-overwrite`} checked={overwrite} onCheckedChange={setOverwrite} />
        </SettingRow>
        <div className="space-y-3 py-5">
          <ResourceFeedback error={action.error} notice={action.notice} />
          {/* 三步有先后，做完一步亮一盏灯。 */}
          <ol className="grid gap-2 sm:grid-cols-3">
            <StepCard number={1} title="测试连接" done={done.includes('test')}>
              <Button
                size="sm"
                variant="secondary"
                aria-label="测试连接"
                disabled={blocked}
                onClick={() =>
                  void run(
                    'test',
                    (options) => api.testExternalDatabaseConnection(target, options),
                    '可以连接到目标数据库',
                  )
                }
              >
                测试
              </Button>
            </StepCard>
            <StepCard number={2} title="迁移数据" done={done.includes('migrate')}>
              <ConfirmAction
                title="迁移数据"
                confirmLabel="开始迁移"
                destructive={overwrite}
                description={`把当前的全部数据复制到目标 ${name} 数据库。${overwrite ? '目标数据库里原有的 Metapi 数据会先清空。' : '目标数据库里已有数据时会停止，不做改动。'}`}
                busy={blocked}
                onConfirm={() =>
                  run(
                    'migrate',
                    (options) => api.migrateExternalDatabase({ ...target, overwrite }, options),
                    '数据已迁移',
                  )
                }
              >
                迁移
              </ConfirmAction>
            </StepCard>
            <StepCard number={3} title="重启后使用" done={done.includes('save')}>
              <ConfirmAction
                title="重启后使用新数据库"
                confirmLabel="保存"
                description={`下次重启后使用目标 ${name} 数据库。请先完成数据迁移，否则重启后看不到现有的站点和连接。`}
                busy={blocked}
                onConfirm={() =>
                  run('save', (options) => api.updateRuntimeDatabaseConfig(target, options))
                }
              >
                保存
              </ConfirmAction>
            </StepCard>
          </ol>
          {migrated && <p className="cb-muted text-xs leading-relaxed">{migrated}</p>}
        </div>
      </MoreSettings>
    </>
  );
}

function SwitchForm({ onClick, children }: { onClick: () => void; children: ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="cb-muted w-fit cursor-pointer text-xs font-semibold underline underline-offset-4 hover:text-foreground"
    >
      {children}
    </button>
  );
}

function AddressFields({
  dialect,
  address,
  onChange,
  onPaste,
  children,
}: {
  dialect: 'mysql' | 'postgres';
  address: DatabaseAddress;
  onChange: (address: DatabaseAddress) => void;
  /** 粘贴的是完整连接地址时返回 true，不再当成主机名。 */
  onPaste: (text: string) => boolean;
  children: ReactNode;
}) {
  const input = (key: keyof DatabaseAddress, placeholder?: string) => (
    <Input
      autoComplete={key === 'password' ? 'new-password' : 'off'}
      type={key === 'password' ? 'password' : 'text'}
      inputMode={key === 'port' ? 'numeric' : undefined}
      placeholder={placeholder}
      value={address[key]}
      onChange={(event) => onChange({ ...address, [key]: event.target.value })}
      onPaste={
        key === 'host'
          ? (event) => {
              if (onPaste(event.clipboardData.getData('text'))) event.preventDefault();
            }
          : undefined
      }
    />
  );
  return (
    <div className="grid grid-cols-2 gap-x-3 gap-y-4 py-5 sm:grid-cols-6">
      <div className="col-span-full sm:col-span-4">
        <Field label="主机">{input('host', 'db.example.com，也可以粘贴连接地址')}</Field>
      </div>
      <div className="sm:col-span-2">
        <Field label="端口">{input('port', DEFAULT_PORTS[dialect])}</Field>
      </div>
      <div className="sm:col-span-2">
        <Field label="数据库名">{input('database', 'metapi')}</Field>
      </div>
      <div className="sm:col-span-2">
        <Field label="用户名">{input('user')}</Field>
      </div>
      <div className="sm:col-span-2">
        <Field label="密码">{input('password')}</Field>
      </div>
      <div className="col-span-full">{children}</div>
    </div>
  );
}

function StepCard({
  number,
  title,
  done,
  children,
}: {
  number: number;
  title: string;
  done: boolean;
  children: ReactNode;
}) {
  return (
    <li className="cb-well flex items-center gap-3 rounded-[18px] py-2.5 pr-2.5 pl-4">
      {done ? (
        <span className="flex w-2 justify-center">
          <LineLamp state="on" />
          <span className="sr-only">已完成</span>
        </span>
      ) : (
        <span aria-hidden="true" className="cb-faint w-2 text-control font-semibold tabular-nums">
          {number}
        </span>
      )}
      <span className="min-w-0 flex-1 truncate text-control font-semibold">{title}</span>
      {children}
    </li>
  );
}
