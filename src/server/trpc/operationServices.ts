import { TRPCError } from '@trpc/server';
import type { FastifyReply } from 'fastify';
import { backupFileSchema, runtimeSettingsSchema } from '../../shared/operationResults.js';
import * as credentials from '../services/adminCredentialService.js';
import * as database from '../services/adminDatabaseService.js';
import * as backup from '../services/adminBackupService.js';
import * as settings from '../services/adminSettingsService.js';
import * as monitor from '../services/adminMonitorService.js';
import * as updates from '../services/updateCenterCommandService.js';
import { AdminOperationError, adminRateLimit } from '../services/adminOperationGuard.js';
import { runForegroundPlayground } from '../services/playgroundExecutionService.js';
import type { PlaygroundJobManager } from '../services/playgroundJobService.js';
import type { PlaygroundServices } from './playground.js';
import type { OperationServices } from './operations.js';
import { AdminDiagnostic } from './trpc.js';

const limits = {
  rotate: adminRateLimit('auth-change', 3),
  monitorRead: adminRateLimit('monitor-config-read', 30),
  monitorWrite: adminRateLimit('monitor-config-write', 10),
  monitorSession: adminRateLimit('monitor-session', 10),
};
const codes = {
  INVALID_INPUT: 'BAD_REQUEST', OLD_TOKEN_MISMATCH: 'FORBIDDEN', FORBIDDEN: 'FORBIDDEN',
  NOT_FOUND: 'NOT_FOUND', CONFLICT: 'CONFLICT', RATE_LIMITED: 'TOO_MANY_REQUESTS',
  OPERATION_FAILED: 'INTERNAL_SERVER_ERROR', UPSTREAM_FAILED: 'BAD_GATEWAY',
} as const;

function operationError(error: unknown): never {
  if (!(error instanceof AdminOperationError)) throw error;
  throw new TRPCError({
    code: codes[error.code], cause: new AdminDiagnostic(error.message, error.code, error.retryAfterSec),
  });
}

async function execute<T>(fn: () => T | Promise<T>): Promise<T> {
  try { return await fn(); } catch (error) { operationError(error); }
}

export function operationServices(clientIp: string, reply: FastifyReply): OperationServices {
  return {
    limit(name) {
      try { limits[name](clientIp); }
      catch (error) {
        if (error instanceof AdminOperationError && error.retryAfterSec) reply.header('retry-after', error.retryAfterSec);
        operationError(error);
      }
    },
    credential: () => execute(credentials.readAdminCredential),
    rotate: input => execute(() => credentials.rotateAdminCredential(input)),
    workspace: () => execute(settings.readWorkspace),
    readSettings: () => execute(async () => runtimeSettingsSchema.parse(await settings.readAdminSettings(clientIp))),
    saveSettings: input => execute(() => settings.saveAdminSettings(input, clientIp)),
    apply: input => execute(() => settings.applyPendingSettings(input)),
    testProxy: (input, signal) => execute(() => settings.testSystemProxy(input, signal)),
    testNotification: input => execute(() => settings.testNotification(input)),
    maintain: input => execute(() => settings.runAdminMaintenance(input)),
    database: () => execute(database.readRuntimeDatabase),
    saveDatabase: input => execute(() => database.saveRuntimeDatabase(input)),
    testDatabase: input => execute(() => database.testRuntimeDatabase(input)),
    migrate: input => execute(() => database.migrateRuntimeDatabase(input)),
    exportBackup: input => execute(async () => backupFileSchema.parse(await backup.exportAdminBackup(input))),
    importBackup: input => execute(() => backup.importAdminBackup(input)),
    webdav: () => execute(backup.readAdminWebdav),
    saveWebdav: input => execute(() => backup.saveAdminWebdav(input)),
    exportWebdav: input => execute(() => backup.exportAdminWebdav(input)),
    importWebdav: input => execute(() => backup.importAdminWebdav(input)),
    monitor: () => execute(monitor.readMonitorSettings),
    saveMonitor: input => execute(() => monitor.saveMonitorSettings(input)),
    session: input => execute(() => monitor.issueMonitorSession(input, header => reply.header('set-cookie', header))),
    updateStatus: () => execute(updates.readUpdateStatus),
    check: input => execute(() => updates.checkForUpdates(input)),
    configure: input => execute(() => updates.changeUpdateConfig(input)),
    submit: input => execute(() => updates.submitUpdateCommand(input)),
  };
}

export function playgroundServices(jobs: PlaygroundJobManager, shutdown: AbortSignal): PlaygroundServices {
  return {
    run: (input, signal, emit) => execute(() => runForegroundPlayground(
      input, signal ? AbortSignal.any([signal, shutdown]) : shutdown,
      emit && (async (_bytes, connection, events) => {
        for (const payload of events) {
          connection.throwIfAborted();
          await emit({ type: 'event', payload });
        }
      }),
    )),
    start(input) { try { return jobs.start(input); } catch (error) { operationError(error); } },
    read(input) { try { return jobs.read(input); } catch (error) { operationError(error); } },
    cancel(input) { try { return jobs.cancel(input); } catch (error) { operationError(error); } },
    subscribe(...args) { try { return jobs.subscribe(...args); } catch (error) { operationError(error); } },
  };
}
