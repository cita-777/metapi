import { FilePicker } from '@/components/shared/FilePicker';
import { EnumLabel } from '@/components/shared/EnumLabel';
import { useEffect, useRef, useState } from 'react';
import { formatInteger } from '../../../domain/displayFormat';
import { z } from 'zod';
import { PageHeading, Section, Field, Choice, Toggle } from '@/components/shared/ManagementUi';
import { Input } from '@/components/ui/controls';
import { Textarea } from '@/components/ui/primitives';
import { Button } from '@/components/ui/button';
import { importResultSchema, type ImportResult } from '../../../domain/operationsContracts';
import { ResourceFeedback } from './management/ResourceFeedback';
import { api, useBackup, useOperationsAction, operationsDomains } from './operations/useOperations';
import { ConfirmAction, dateLabel, downloadOperationsJson } from './operations/OperationsUi';

type ExportType = 'all'|'accounts'|'preferences';
const types = [{value:'all',label:'全部配置'},{value:'accounts',label:'账号与路由'},{value:'preferences',label:'设置偏好'}];
const objectSchema = z.record(z.string(),z.unknown());
function previewBackup(text: string) {
  const root = objectSchema.parse(JSON.parse(text));
  if(root.version === 1) throw new Error('不支持演示工作区格式，请选择正式备份');
  if(root.timestamp == null) throw new Error('备份缺少 timestamp');
  const accountSection = objectSchema.safeParse(root.accounts);
  const preferences = objectSchema.safeParse(root.preferences);
  const accountData = accountSection.success ? accountSection.data : root;
  const settings = preferences.success ? preferences.data.settings : root.settings;
  return {root,version:String(root.version ?? '旧版格式'),type:String(root.type ?? 'all'),sites:Array.isArray(accountData.sites) ? accountData.sites.length : null,accounts:Array.isArray(accountData.accounts) ? accountData.accounts.length : null,settings:Array.isArray(settings) ? settings.length : null};
}
export default function ImportExportPage() {
  const resource = useBackup(); const action = useOperationsAction(); const [type,setType] = useState<ExportType>('all');
  const [source,setSource] = useState(''); const [fileError,setFileError] = useState(''); const [preview,setPreview] = useState<ReturnType<typeof previewBackup> | null>(null); const [result,setResult] = useState<ImportResult | null>(null); const [unknownOutcome,setUnknownOutcome] = useState(false); const fileInput = useRef<HTMLInputElement>(null);
  const [selectedFile, setSelectedFile] = useState<{ name: string; size: number } | null>(null);
  const sourceRevision = useRef(0);
  useEffect(() => () => { sourceRevision.current += 1; }, []);
  const changeSource = (text: string) => {
    sourceRevision.current += 1;
    setSource(text);
    setPreview(null);
    setResult(null);
    setUnknownOutcome(false);
    setFileError('');
    setSelectedFile(null);
  };
  const inspect = (text: string) => {setSource(text);setPreview(null);setFileError('');setResult(null);try{setPreview(previewBackup(text));}catch(error){setFileError(error instanceof Error?error.message:'备份格式无效');}};
  const selectFile = async (file: File) => {
    changeSource('');
    const revision = sourceRevision.current;
    setSelectedFile({ name: file.name, size: file.size });
    if (file.size > 15 * 1024 * 1024) {
      setFileError('备份文件不能超过 15 MiB');
      return;
    }
    try {
      const text = await file.text();
      if (revision === sourceRevision.current) inspect(text);
    } catch {
      if (revision === sourceRevision.current) setFileError('无法读取备份文件');
    }
  };
  const finishImport = (response: unknown, submittedRevision?: number) => {
    const parsed = importResultSchema.safeParse(response);
    setUnknownOutcome(!parsed.success);
    setResult(parsed.success ? parsed.data : null);
    if (parsed.success && (parsed.data.success || parsed.data.allImported) && submittedRevision === sourceRevision.current) {
      setSource('');
      setPreview(null);
      setSelectedFile(null);
      if (fileInput.current) fileInput.current.value = '';
    }
  };
  return <div className="space-y-5"><PageHeading title="导入与导出" description="使用正式 Metapi 配置备份。导出含访问凭据，仅保存在你发起的下载文件中。" /><ResourceFeedback loading={resource.loading} error={resource.error ?? action.error} notice={action.notice} retry={() => void resource.reload()} />
    <Section title="导出本地备份" description="备份用于恢复配置，使用统计和运行日志按现有实例保留规则处理。"><Choice label="导出范围" value={type} options={types} onChange={(value) => {if(value==='all'||value==='accounts'||value==='preferences')setType(value);}} /><Button disabled={action.busy} onClick={() => void action.run((options) => api.exportBackup(type,options),[],'备份已生成').then((response) => {if(response && typeof response==='object' && 'timestamp' in response)downloadOperationsJson(`metapi-${type}-${new Date().toISOString().slice(0,10)}`,response);})}>下载配置备份</Button></Section>
    <Section title="导入本地备份" description="先检查预览，确认后才写入服务器。最终格式与关联校验由服务器执行；账号和设置可能分段提交。"><FilePicker inputRef={fileInput} label="选择备份文件" accept="application/json,.json" onChange={(event) => {const file=event.target.files?.[0];if(file)void selectFile(file);}}><span className="min-w-0 break-words text-sm text-muted-foreground">{selectedFile ? <span translate="no" title={`${selectedFile.name} · ${formatInteger(selectedFile.size)} B`}>{selectedFile.name} · {formatInteger(selectedFile.size)} B</span> : '未选择文件'}</span></FilePicker><Textarea aria-label="备份 JSON" rows={5} value={source} onChange={(event) => {changeSource(event.target.value);if(fileInput.current)fileInput.current.value='';}} placeholder="也可以粘贴备份 JSON；内容不会写入浏览器持久缓存。" /><Button size="sm" variant="secondary" disabled={!source} onClick={() => inspect(source)}>检查备份预览</Button><ResourceFeedback error={fileError} />
      {preview && <div className="cb-well rounded-xl p-3 text-sm"><p>版本：{preview.version} · 类型：<EnumLabel kind="backupType" value={preview.type} /></p><p>站点：{preview.sites ?? '按旧格式解析'} · 账号：{preview.accounts ?? '按旧格式解析'} · 设置：{preview.settings ?? '按旧格式解析'}</p><p className="cb-faint mt-2 text-xs">这是本地结构预览，尚未修改服务器。</p></div>}
      <ConfirmAction title="确认导入" busy={action.busy || !preview} description="将覆盖备份请求的配置范围。若账号段成功但设置段失败，账号改动会保留；页面会列出已提交段。" onConfirm={async () => {if(!preview)return;const revision=sourceRevision.current;finishImport(await action.run((options) => api.importBackup(preview.root,options),operationsDomains),revision);}} />
    </Section>
    {unknownOutcome && <Section title="导入结果未知" description="没有收到可验证的导入结果，服务器可能已经提交部分数据。相关资源已要求重新读取，请核对现状后再确认覆盖。"><Button onClick={() => void resource.reload()}>回读当前配置</Button></Section>}
    {result && <Section title={result.outcome==='complete'?'导入完成':result.outcome==='partial'?'部分导入已提交':'导入失败'} description={result.message}><ul className="space-y-2 text-sm">{Object.entries(result.sectionResults).map(([name,status]) => <li key={name}>{name==='accounts'?'账号与路由':'设置偏好'}：{{notRequested:'未请求',committed:'已提交',failed:'失败',notStarted:'未开始'}[status]}</li>)}</ul><p className="text-sm">运行应用：{result.application.state==='applied'?'已生效':'待处理'} {result.application.pendingFields.join('、')}</p>{result.warnings?.map((warning) => <p key={warning} className="cb-muted text-xs">{warning}</p>)}{result.application.pendingFields.length>0 && <Button onClick={() => void action.run(api.applyRuntimeSettings)}>重试运行应用</Button>}</Section>}
    {resource.data && <WebdavForm key={JSON.stringify(resource.data.config)} initial={resource.data} onImport={finishImport} />}
  </div>;
}

function WebdavForm({initial,onImport}:{initial:NonNullable<ReturnType<typeof useBackup>['data']>;onImport(response:unknown):void}) {
  const action=useOperationsAction();const [draft,setDraft]=useState(initial.config);const [password,setPassword]=useState('');const [clearPassword,setClearPassword]=useState(false);
  const patch=(value:Partial<typeof draft>)=>setDraft((current)=>({...current,...value}));const dirty=JSON.stringify(draft)!==JSON.stringify(initial.config)||!!password||clearPassword;
  return <Section title="WebDAV 自动备份" description="填写完整文件 URL。定时任务执行真实上传；手工导入只在确认后执行。"><div className="grid gap-4 sm:grid-cols-2"><Field label="WebDAV 文件 URL"><Input value={draft.fileUrl} onChange={(event)=>patch({fileUrl:event.target.value})} /></Field><Field label="用户名"><Input value={draft.username} onChange={(event)=>patch({username:event.target.value})} /></Field><Field label="密码" hint={`已保存：${initial.config.passwordMasked||'未配置'}；留空保留`}><Input type="password" autoComplete="new-password" value={password} onChange={(event)=>setPassword(event.target.value)} /></Field><Field label="备份类型"><Choice label="WebDAV 备份类型" value={draft.exportType} options={types} onChange={(value)=>{if(value==='all'||value==='accounts'||value==='preferences')patch({exportType:value});}} /></Field><Field label="自动备份 Cron"><Input value={draft.autoSyncCron} onChange={(event)=>patch({autoSyncCron:event.target.value})} /></Field></div><Toggle label="启用 WebDAV" checked={draft.enabled} onChange={(enabled)=>patch({enabled})} /><Toggle label="启用定时上传" checked={draft.autoSyncEnabled} onChange={(autoSyncEnabled)=>patch({autoSyncEnabled})} /><Toggle label="清除已保存的 WebDAV 密码" checked={clearPassword} onChange={setClearPassword} /><p className="cb-muted text-xs">上次同步：{dateLabel(initial.state.lastSyncAt)} {initial.state.lastError&&`· ${initial.state.lastError}`}</p><ResourceFeedback error={action.error} notice={action.notice} />
    {dirty&&<p className="cb-muted text-xs">有未保存修改。上传和恢复使用服务器已保存的 WebDAV 配置。</p>}<div className="flex flex-wrap gap-2"><Button disabled={action.busy} onClick={()=>void action.run((options)=>api.saveBackupWebdavConfig({enabled:draft.enabled,fileUrl:draft.fileUrl,username:draft.username,password:password||undefined,clearPassword,exportType:draft.exportType,autoSyncEnabled:draft.autoSyncEnabled,autoSyncCron:draft.autoSyncCron},options))}>保存 WebDAV 配置</Button><Button variant="secondary" disabled={action.busy||!initial.config.enabled} onClick={()=>void action.run((options)=>api.exportBackupToWebdav(initial.config.exportType,options),['settings'],'WebDAV 上传完成')}>上传到已保存的 WebDAV</Button><ConfirmAction title="从 WebDAV 恢复" busy={action.busy||!initial.config.enabled} description={`将从已保存的 ${initial.config.fileUrl} 下载备份并覆盖对应配置范围。当前草稿不参与操作。`} onConfirm={async()=>{onImport(await action.run(api.importBackupFromWebdav,operationsDomains));}} /></div>
  </Section>;
}
