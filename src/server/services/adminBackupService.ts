import { backupExportSchema, backupImportSchema, backupWebdavSchema, webdavTransferSchema } from '../../shared/adminOperations.js';
import { AdminOperationError, guardAdminOperation, parseAdminInput } from './adminOperationGuard.js';
import {
  BackupImportError, BackupWebdavConfigError, exportBackup, exportBackupToWebdav, getBackupWebdavConfig, importBackup,
  importBackupFromWebdav, saveBackupWebdavConfig, type BackupImportResult,
} from './backupService.js';
import { serializeRuntimeSettingsWrite } from './runtimeSettingsWriteQueue.js';

// 导出文件是单独授权的敏感结果。导入回执只传递已提交段和生效状态，禁止回传设置值。
export async function exportAdminBackup(input: unknown): ReturnType<typeof exportBackup> {
  const { type = 'all' } = parseAdminInput(backupExportSchema, input);
  return guardAdminOperation('备份导出失败', () => exportBackup(type));
}

function receipt(result: BackupImportResult) {
  // 第三方导入的逐条说明含有文件里的标识，只返回需要用户处理的类别。
  const codes = result.warnings?.map(warning => typeof warning === 'string' ? 'reviewSkippedEntries' as const : warning.code);
  return {
    outcome: result.outcome, allImported: result.allImported, committedSections: result.committedSections,
    sectionResults: result.sectionResults, application: result.application, summary: result.summary, routeRefresh: result.routeRefresh,
    warningCount: codes?.length ?? 0, warningCodes: [...new Set(codes)], message: result.message,
  };
}

async function importSections(run: () => Promise<BackupImportResult>) {
  return guardAdminOperation('备份导入结果未确认，请核实已提交的数据', async () => {
    try {
      return receipt(await run());
    } catch (error) {
      if (!(error instanceof BackupImportError)) throw error;
      if (error.statusCode === 400) throw new AdminOperationError('INVALID_INPUT', '备份校验失败');
      // 部分提交是确定的业务结果，客户端不能重发已生效的段。
      return receipt(error.result);
    }
  });
}

export async function importAdminBackup(input: unknown) {
  const { data } = parseAdminInput(backupImportSchema, input, '备份校验失败');
  return importSections(() => importBackup(data));
}

export function readAdminWebdav() {
  return guardAdminOperation('读取 WebDAV 配置失败', getBackupWebdavConfig);
}

export async function saveAdminWebdav(input: unknown) {
  const patch = parseAdminInput(backupWebdavSchema, input);
  return guardAdminOperation('WebDAV 配置保存失败', () => serializeRuntimeSettingsWrite(async () => {
    try {
      return await saveBackupWebdavConfig({ ...patch, password: patch.password || undefined });
    } catch (error) {
      if (error instanceof BackupWebdavConfigError) throw new AdminOperationError('INVALID_INPUT', error.message);
      throw error;
    }
  }));
}

export async function exportAdminWebdav(input: unknown) {
  const target = parseAdminInput(webdavTransferSchema, input);
  return guardAdminOperation('WebDAV 导出失败', async () => {
    const { exportType, syncedAt, stateSaved } = await exportBackupToWebdav(target);
    return { exportType, syncedAt, stateSaved };
  });
}

export async function importAdminWebdav(input: unknown) {
  const target = parseAdminInput(webdavTransferSchema, input);
  return importSections(() => importBackupFromWebdav(target));
}
