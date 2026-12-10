import { enumLabelText, enumOptions, resolveEnumLabel } from '../../../../domain/enumLabels';
import { useI18n } from '../../../../i18n';
import { EnumLabel } from '@/components/shared/EnumLabel';
import { useState } from 'react';
import { z } from 'zod';
import { useDomainResource } from '@/app/domainResources';
import { Field, Choice, Section, Toggle } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/controls';
import { ResourceFeedback } from '../management/ResourceFeedback';
import { api, useOperationsAction } from './useOperations';
import { ConfirmAction } from './OperationsUi';
const databaseStateSchema = z.object({ success:z.boolean(), active:z.object({dialect:z.string(),connection:z.string(),ssl:z.boolean()}),saved:z.object({dialect:z.string(),connection:z.string(),ssl:z.boolean()}).nullable(),restartRequired:z.boolean() });
export function DatabasePanel() {
  const { t } = useI18n();
  const resource = useDomainResource(['settings'],async (signal) => databaseStateSchema.parse(await api.getRuntimeDatabaseConfig({signal})));
  const action = useOperationsAction(); const [dialect,setDialect] = useState<'sqlite'|'mysql'|'postgres'>('sqlite'); const [connectionString,setConnection] = useState(''); const [ssl,setSsl] = useState(false); const [overwrite,setOverwrite] = useState(false);
  const payload = {dialect,connectionString,ssl};
  const dialectLabel = enumLabelText(resolveEnumLabel('databaseDialect', dialect), t);
  return <Section title="数据库" description="保存连接配置需要重启；连通性测试不迁移数据。迁移会向目标数据库写入当前完整数据。"><ResourceFeedback loading={resource.loading} error={resource.error ?? action.error} notice={action.notice} retry={() => void resource.reload()} />
    {resource.data && <div className="cb-well space-y-1 rounded-xl p-3 text-sm"><p>当前运行：<EnumLabel kind="databaseDialect" value={resource.data.active.dialect} /> · <span translate="no">{resource.data.active.connection}</span></p><p>已保存：{resource.data.saved ? <><EnumLabel kind="databaseDialect" value={resource.data.saved.dialect} /> · <span translate="no">{resource.data.saved.connection}</span></> : '环境默认配置'}</p><p>{resource.data.restartRequired ? '配置已保存，重启后生效' : '当前配置已生效'}</p></div>}
    <div className="grid gap-4 sm:grid-cols-2"><Field label="数据库类型"><Choice label="数据库类型" value={dialect} onChange={(value) => {if(value==='sqlite'||value==='mysql'||value==='postgres')setDialect(value);}} options={enumOptions('databaseDialect', ['sqlite','mysql','postgres'])} /></Field><Field label="目标连接字符串" hint="输入完整目标连接，保存后仅回读脱敏值。"><Input type="password" autoComplete="new-password" value={connectionString} onChange={(event) => setConnection(event.target.value)} /></Field></div>
    <Toggle label="数据库 SSL" checked={ssl} onChange={setSsl} /><Toggle label="允许覆盖目标数据库" checked={overwrite} onChange={setOverwrite} hint="仅用于明确确认后的数据迁移。" />
    <div className="flex flex-wrap gap-2"><Button size="sm" disabled={action.busy} onClick={() => void action.run((options) => api.testExternalDatabaseConnection(payload,options), [], '数据库连接测试成功')}>测试连接</Button><ConfirmAction title="保存数据库配置" description={`将保存 ${dialectLabel} 连接配置，当前进程继续使用现有数据库，重启后切换。`} busy={action.busy} onConfirm={async () => {await action.run((options) => api.updateRuntimeDatabaseConfig(payload,options));}} /><ConfirmAction title="迁移到目标数据库" description={`将完整数据写入目标 ${dialectLabel} 数据库。${overwrite ? '已允许覆盖目标已有数据。' : '目标已有数据时会拒绝覆盖。'}迁移本身不切换当前运行数据库。`} busy={action.busy} onConfirm={async () => {await action.run((options) => api.migrateExternalDatabase({...payload,overwrite},options),[],'数据迁移完成');}} /></div>
  </Section>;
}
