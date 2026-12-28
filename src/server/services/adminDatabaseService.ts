import { inArray } from 'drizzle-orm';
import { databaseMigrationSchema, databaseTargetSchema } from '../../shared/adminOperations.js';
import { config } from '../config.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { upsertSetting } from '../db/upsertSetting.js';
import { parseSettingFromMap } from '../runtimeSettingsHydration.js';
import {
  DatabaseTargetNotEmptyError, migrateCurrentDatabase, normalizeMigrationInput, testDatabaseConnection,
  type MigrationDialect, type NormalizedDatabaseMigrationInput,
} from './databaseMigrationService.js';
import { AdminOperationError, guardAdminOperation, parseAdminInput, recordSettingsEvent } from './adminOperationGuard.js';
import { isCurrentDatabase } from './runtimeDatabaseIdentity.js';
import { serializeRuntimeSettingsWrite } from './runtimeSettingsService.js';

type DatabaseTarget = Pick<NormalizedDatabaseMigrationInput, 'dialect' | 'connectionString' | 'ssl'>;

function parseTarget(input: unknown, migration = false) {
  const target = parseAdminInput(migration ? databaseMigrationSchema : databaseTargetSchema, input);
  try {
    const normalized = normalizeMigrationInput(target);
    if (!normalized.connectionString) throw new Error();
    return normalized;
  } catch {
    throw new AdminOperationError('INVALID_INPUT', '数据库连接地址与所选类型不匹配');
  }
}

function displayConnection(dialect: MigrationDialect, value: string): string {
  if (dialect === 'sqlite') return value || '(default sqlite path)';
  try {
    const url = new URL(value);
    // 查询参数也可能包含密码、CA 路径和访问令牌。
    return url.protocol + '//' + url.host + url.pathname;
  } catch {
    return '****';
  }
}

function describeTarget(target: DatabaseTarget) {
  return { dialect: target.dialect, connection: displayConnection(target.dialect, target.connectionString), ssl: target.ssl };
}

function databaseState(saved: DatabaseTarget | null) {
  const active = { dialect: runtimeDbDialect, connectionString: config.dbUrl.trim(), ssl: config.dbSsl };
  return {
    active: describeTarget(active), saved: saved && describeTarget(saved),
    restartRequired: !!saved && (active.dialect !== saved.dialect
      || active.connectionString !== saved.connectionString || active.ssl !== saved.ssl),
  };
}

export function readRuntimeDatabase() {
  return guardAdminOperation('读取数据库运行配置失败', async () => {
    const rows: Array<typeof schema.settings.$inferSelect> = await db.select().from(schema.settings).where(inArray(schema.settings.key, ['db_type', 'db_url', 'db_ssl'])).all();
    const settings = new Map<string, string>(rows.map((row) => [row.key, row.value ?? '']));
    const dialect = parseSettingFromMap(settings, 'db_type');
    const connectionString = parseSettingFromMap(settings, 'db_url');
    const ssl = parseSettingFromMap(settings, 'db_ssl');
    if (typeof dialect !== 'string' || typeof connectionString !== 'string') return databaseState(null);
    try {
      return databaseState(normalizeMigrationInput({ dialect, connectionString, ssl }));
    } catch {
      return databaseState(null);
    }
  });
}

// 只提交下一次启动要读取的选择。打开目标库、检查数据库契约和回退仍由启动流程负责。
export async function saveRuntimeDatabase(input: unknown) {
  const target = parseTarget(input);
  return guardAdminOperation('数据库运行配置保存失败', () => serializeRuntimeSettingsWrite(async () => {
    await db.transaction(async (tx: typeof db) => {
      await upsertSetting('db_type', target.dialect, tx);
      await upsertSetting('db_url', target.connectionString, tx);
      await upsertSetting('db_ssl', target.ssl, tx);
    });
    await recordSettingsEvent('数据库运行配置已更新', `已保存运行数据库配置：${target.dialect}${target.ssl ? ' (SSL)' : ''}（重启后生效）`);
    return databaseState(target);
  }));
}

export async function testRuntimeDatabase(input: unknown) {
  const target = parseTarget(input);
  return guardAdminOperation('数据库连接失败', async () => {
    await testDatabaseConnection(target);
    return describeTarget(target);
  });
}

export async function migrateRuntimeDatabase(input: unknown) {
  const target = parseTarget(input, true);
  return guardAdminOperation('数据库迁移失败', () => serializeRuntimeSettingsWrite(async () => {
    if (isCurrentDatabase(target.dialect, target.connectionString)) {
      throw new AdminOperationError('CONFLICT', '不能将当前数据库迁移到自身');
    }
    const result = await migrateCurrentDatabase(target).catch((error) => {
      if (error instanceof DatabaseTargetNotEmptyError) throw new AdminOperationError('CONFLICT', error.message);
      throw error;
    });
    const { rows } = result;
    await recordSettingsEvent('数据库迁移已完成',
      `目标 ${result.dialect}，已迁移站点 ${rows.sites}、账号 ${rows.accounts}、令牌 ${rows.accountTokens}、路由 ${rows.tokenRoutes}、通道 ${rows.routeChannels}、设置 ${rows.settings}`);
    return { ...result, connection: displayConnection(target.dialect, target.connectionString) };
  }));
}
