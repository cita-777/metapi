import { z } from 'zod';
import { operationsQuerySchema, queryCheckinLogs } from '../../services/operationsRecordService.js';
import { saveRuntimeSettings } from '../../services/runtimeSettingsService.js';
import { getRequestClientIp } from '../../middleware/auth.js';
import { FastifyInstance } from 'fastify';
import { config } from '../../config.js';
import { checkinAccount, checkinAll } from '../../services/checkinService.js';
import { startBackgroundTask, summarizeCheckinResults } from '../../services/backgroundTaskService.js';
import { listCheckinLogs } from '../../services/checkinLogService.js';

const checkinQuerySchema = operationsQuerySchema.extend({ includeDetached: z.enum(['0', '1']).optional() });

function buildCheckinAccountLabel(item: any): string {
  const username = item?.username || (item?.accountId ? `#${item.accountId}` : 'unknown');
  const site = item?.site || 'unknown-site';
  return `${username} @ ${site}`;
}

function buildCheckinReason(item: any): string {
  const message = String(item?.result?.message || '').trim();
  if (!message) return '';
  if (message.length <= 32) return message;
  return `${message.slice(0, 32)}...`;
}

function buildCheckinTaskDetailMessage(results: any[]): string {
  if (!Array.isArray(results) || results.length === 0) return '';

  const successRows = results.filter((item) => {
    const status = item?.result?.status;
    if (status === 'skipped' || item?.result?.skipped) return false;
    return !!item?.result?.success;
  });
  const skippedRows = results.filter((item) => {
    const status = item?.result?.status;
    return status === 'skipped' || !!item?.result?.skipped;
  });
  const failedRows = results.filter((item) => {
    const status = item?.result?.status;
    if (status === 'skipped' || item?.result?.skipped) return false;
    return !item?.result?.success;
  });

  const renderRows = (rows: any[], withReason = false) => {
    const sliced = rows.slice(0, 12).map((item) => {
      const base = buildCheckinAccountLabel(item);
      if (!withReason) return base;
      const reason = buildCheckinReason(item);
      return reason ? `${base}(${reason})` : base;
    });
    if (rows.length > 12) sliced.push(`...等${rows.length}个`);
    return sliced.join('、');
  };

  const segments: string[] = [
    `成功(${successRows.length}): ${successRows.length > 0 ? renderRows(successRows) : '-'}`,
    `跳过(${skippedRows.length}): ${skippedRows.length > 0 ? renderRows(skippedRows, true) : '-'}`,
    `失败(${failedRows.length}): ${failedRows.length > 0 ? renderRows(failedRows, true) : '-'}`,
  ];
  return segments.join('\n');
}

export async function checkinRoutes(app: FastifyInstance) {
  // Trigger check-in for all accounts
  app.post('/api/checkin/trigger', async (request, reply) => {
    const parsed = z.object({ accountIds: z.array(z.number().int().positive()).min(1).max(500).optional() }).strict().safeParse(request.body ?? {});
    if (!parsed.success) return reply.code(400).send({ success: false, message: '签到账号范围无效，最多 500 项' });
    const accountIds = parsed.data.accountIds ? [...new Set(parsed.data.accountIds)].sort((a, b) => a - b) : undefined;
    const { task, reused } = startBackgroundTask(
      {
        type: 'checkin',
        title: '全部账号签到',
        dedupeKey: accountIds ? `checkin:${accountIds.join(',')}` : 'checkin-all',
        notifyOnFailure: true,
        successTitle: (currentTask) => {
          const summary = (currentTask.result as any)?.summary;
          if (!summary) return '全部账号签到已完成';
          return `全部账号签到已完成（成功${summary.success}/跳过${summary.skipped}/失败${summary.failed}）`;
        },
        failureTitle: () => '全部账号签到失败',
        successMessage: (currentTask) => {
          const summary = (currentTask.result as any)?.summary;
          const results = (currentTask.result as any)?.results;
          if (!summary) return '全部账号签到任务已完成';
          const detail = buildCheckinTaskDetailMessage(Array.isArray(results) ? results : []);
          return detail
            ? `全部账号签到完成：成功 ${summary.success}，跳过 ${summary.skipped}，失败 ${summary.failed}\n${detail}`
            : `全部账号签到完成：成功 ${summary.success}，跳过 ${summary.skipped}，失败 ${summary.failed}`;
        },
        failureMessage: (currentTask) => `全部账号签到任务失败：${currentTask.error || '未知错误'}`,
      },
      async () => {
        const results = await checkinAll({ accountIds, scheduleMode: config.checkinScheduleMode });
        return {
          summary: summarizeCheckinResults(results),
          total: results.length,
          results,
        };
      },
    );

    return reply.code(202).send({
      success: true,
      queued: true,
      reused,
      jobId: task.id,
      status: task.status,
      message: reused
        ? '签到任务执行中，请稍后查看签到日志'
        : '已开始全部签到，请稍后查看签到日志',
    });
  });

  // Trigger check-in for a specific account
  app.post<{ Params: { id: string } }>('/api/checkin/trigger/:id', async (request) => {
    const id = parseInt(request.params.id, 10);
    const result = await checkinAccount(id, { trigger: 'manual', scheduleMode: config.checkinScheduleMode });
    return result;
  });

  // Get check-in logs
  app.get<{ Querystring: { limit?: string; offset?: string; accountId?: string; view?: string } }>('/api/checkin/logs', async (request, reply) => {
    if (request.query.view === 'query') {
      const parsed = checkinQuerySchema.safeParse(request.query);
      if (!parsed.success) return reply.code(400).send({ success: false, message: '签到查询参数无效' });
      return queryCheckinLogs(parsed.data, { includeDetached: parsed.data.includeDetached === '1' });
    }
    const limit = parseInt(request.query.limit || '50', 10);
    const offset = parseInt(request.query.offset || '0', 10);
    const accountId = request.query.accountId ? parseInt(request.query.accountId, 10) : undefined;
    return listCheckinLogs({ accountId, limit, offset });
  });

  // Update check-in schedule
  app.put<{ Body: { mode?: 'cron' | 'interval'; cron?: string; intervalHours?: number } }>('/api/checkin/schedule', async (request) => {
    try {
      const body = request.body || {};
      const nextMode: 'cron' | 'interval' = body.mode === 'interval' ? 'interval' : 'cron';
      const nextCron = typeof body.cron === 'string' ? body.cron : undefined;
      const nextIntervalHours = body.intervalHours !== undefined ? Number(body.intervalHours) : undefined;
      const normalizedIntervalHours = typeof nextIntervalHours === 'number' && Number.isFinite(nextIntervalHours)
        ? Math.trunc(nextIntervalHours)
        : undefined;

      const saved = await saveRuntimeSettings({
        checkinScheduleMode: nextMode,
        checkinCron: nextCron,
        checkinIntervalHours: normalizedIntervalHours,
      }, getRequestClientIp(request));
      if (!saved.success) return { error: saved.message };
      return {
        success: true,
        mode: nextMode,
        cron: nextCron,
        intervalHours: normalizedIntervalHours,
      };
    } catch (err: any) {
      return { error: err.message };
    }
  });
}
