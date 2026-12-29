import { z } from 'zod';
import {
  adminRotationSchema, backupExportSchema, backupImportSchema, backupWebdavSchema,
  databaseMigrationSchema, databaseTargetSchema, emptyCommandSchema, maintenanceCommandSchema,
  monitorSettingsSchema, notificationTestSchema, proxyTestSettingsSchema, runtimeSettingsPatchSchema,
  updateCommandSchema, updateConfigSchema, webdavTransferSchema,
} from '../../shared/adminOperations.js';
import * as result from '../../shared/operationResults.js';
import { trpc } from './trpc.js';

type Input<T extends z.ZodType> = z.output<T>;
type Handler<I extends z.ZodType, O extends z.ZodType> = (input: Input<I>, signal?: AbortSignal) => Promise<z.input<O>>;
type Read<O extends z.ZodType> = () => Promise<z.input<O>>;

export interface OperationServices {
  limit(name: 'rotate' | 'monitorRead' | 'monitorWrite' | 'monitorSession'): void;
  credential: Read<typeof result.credentialSchema>;
  rotate: Handler<typeof adminRotationSchema, typeof result.rotatedSchema>;
  workspace: Read<typeof result.workspaceSchema>;
  readSettings: Read<typeof result.runtimeSettingsSchema>;
  saveSettings: Handler<typeof runtimeSettingsPatchSchema, typeof result.settingsSavedSchema>;
  apply: Handler<typeof emptyCommandSchema, typeof result.settingsAppliedSchema>;
  testProxy: Handler<typeof proxyTestSettingsSchema, typeof result.proxyProbeSchema>;
  testNotification: Handler<typeof notificationTestSchema, typeof result.notificationResultSchema>;
  maintain: Handler<typeof maintenanceCommandSchema, typeof result.maintenanceResultSchema>;
  database: Read<typeof result.databaseStateSchema>;
  saveDatabase: Handler<typeof databaseTargetSchema, typeof result.databaseStateSchema>;
  testDatabase: Handler<typeof databaseTargetSchema, typeof result.databaseTargetViewSchema>;
  migrate: Handler<typeof databaseMigrationSchema, typeof result.migrationResultSchema>;
  exportBackup: Handler<typeof backupExportSchema, typeof result.backupFileSchema>;
  importBackup: Handler<typeof backupImportSchema, typeof result.importResultSchema>;
  webdav: Read<typeof result.webdavSchema>;
  saveWebdav: Handler<typeof backupWebdavSchema, typeof result.webdavSchema>;
  exportWebdav: Handler<typeof webdavTransferSchema, typeof result.webdavExportResultSchema>;
  importWebdav: Handler<typeof webdavTransferSchema, typeof result.importResultSchema>;
  monitor: Read<typeof result.monitorConfigSchema>;
  saveMonitor: Handler<typeof monitorSettingsSchema, typeof result.monitorConfigSchema>;
  session: Handler<typeof emptyCommandSchema, typeof result.monitorSessionSchema>;
  updateStatus: Read<typeof result.updateStatusSchema>;
  check: Handler<typeof emptyCommandSchema, typeof result.updateStatusSchema>;
  configure: Handler<typeof updateConfigSchema, typeof result.updatePreferencesSchema>;
  submit: Handler<typeof updateCommandSchema, typeof result.acceptedTaskSchema>;
}

// 无效输入同样消耗限额，必须先于 .input 执行。
function limited(name: Parameters<OperationServices['limit']>[0]) {
  return trpc.procedure.use(({ ctx, next }) => {
    ctx.operations.limit(name);
    return next();
  });
}

export const operationRouters = {
  credentials: trpc.router({
    info: trpc.procedure.input(z.void()).output(result.credentialSchema).query(({ ctx }) => ctx.operations.credential()),
    rotate: limited('rotate').input(adminRotationSchema).output(result.rotatedSchema)
      .mutation(({ ctx, input }) => ctx.operations.rotate(input)),
  }),
  settings: trpc.router({
    workspace: trpc.procedure.input(z.void()).output(result.workspaceSchema).query(({ ctx }) => ctx.operations.workspace()),
    read: trpc.procedure.input(z.void()).output(result.runtimeSettingsSchema).query(({ ctx }) => ctx.operations.readSettings()),
    save: trpc.procedure.input(runtimeSettingsPatchSchema).output(result.settingsSavedSchema)
      .mutation(({ ctx, input }) => ctx.operations.saveSettings(input)),
    applyPending: trpc.procedure.input(emptyCommandSchema).output(result.settingsAppliedSchema)
      .mutation(({ ctx, input }) => ctx.operations.apply(input)),
    testProxy: trpc.procedure.input(proxyTestSettingsSchema).output(result.proxyProbeSchema)
      .mutation(({ ctx, input, signal }) => ctx.operations.testProxy(input, signal)),
    testNotification: trpc.procedure.input(notificationTestSchema).output(result.notificationResultSchema)
      .mutation(({ ctx, input }) => ctx.operations.testNotification(input)),
    maintain: trpc.procedure.input(maintenanceCommandSchema).output(result.maintenanceResultSchema)
      .mutation(({ ctx, input }) => ctx.operations.maintain(input)),
  }),
  database: trpc.router({
    state: trpc.procedure.input(z.void()).output(result.databaseStateSchema).query(({ ctx }) => ctx.operations.database()),
    save: trpc.procedure.input(databaseTargetSchema).output(result.databaseStateSchema)
      .mutation(({ ctx, input }) => ctx.operations.saveDatabase(input)),
    test: trpc.procedure.input(databaseTargetSchema).output(result.databaseTargetViewSchema)
      .mutation(({ ctx, input }) => ctx.operations.testDatabase(input)),
    migrate: trpc.procedure.input(databaseMigrationSchema).output(result.migrationResultSchema)
      .mutation(({ ctx, input }) => ctx.operations.migrate(input)),
  }),
  backup: trpc.router({
    export: trpc.procedure.input(backupExportSchema).output(result.backupFileSchema)
      .mutation(({ ctx, input }) => ctx.operations.exportBackup(input)),
    import: trpc.procedure.input(backupImportSchema).output(result.importResultSchema)
      .mutation(({ ctx, input }) => ctx.operations.importBackup(input)),
    webdav: trpc.procedure.input(z.void()).output(result.webdavSchema).query(({ ctx }) => ctx.operations.webdav()),
    saveWebdav: trpc.procedure.input(backupWebdavSchema).output(result.webdavSchema)
      .mutation(({ ctx, input }) => ctx.operations.saveWebdav(input)),
    exportWebdav: trpc.procedure.input(webdavTransferSchema).output(result.webdavExportResultSchema)
      .mutation(({ ctx, input }) => ctx.operations.exportWebdav(input)),
    importWebdav: trpc.procedure.input(webdavTransferSchema).output(result.importResultSchema)
      .mutation(({ ctx, input }) => ctx.operations.importWebdav(input)),
  }),
  monitor: trpc.router({
    settings: limited('monitorRead').input(z.void()).output(result.monitorConfigSchema)
      .query(({ ctx }) => ctx.operations.monitor()),
    save: limited('monitorWrite').input(monitorSettingsSchema).output(result.monitorConfigSchema)
      .mutation(({ ctx, input }) => ctx.operations.saveMonitor(input)),
    session: limited('monitorSession').input(emptyCommandSchema).output(result.monitorSessionSchema)
      .mutation(({ ctx, input }) => ctx.operations.session(input)),
  }),
  updates: trpc.router({
    status: trpc.procedure.input(z.void()).output(result.updateStatusSchema).query(({ ctx }) => ctx.operations.updateStatus()),
    check: trpc.procedure.input(emptyCommandSchema).output(result.updateStatusSchema)
      .mutation(({ ctx, input }) => ctx.operations.check(input)),
    configure: trpc.procedure.input(updateConfigSchema).output(result.updatePreferencesSchema)
      .mutation(({ ctx, input }) => ctx.operations.configure(input)),
    submit: trpc.procedure.input(updateCommandSchema).output(result.acceptedTaskSchema)
      .mutation(({ ctx, input }) => ctx.operations.submit(input)),
  }),
};
