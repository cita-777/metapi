import type { DashboardSummary, UpdateCenterStatus } from "../../api.js";
import type { PiPresentation } from "../../components/PiMascot.js";

export function dashboardPiStatus(
  data: DashboardSummary | null,
  fresh: boolean,
  readError: boolean,
): PiPresentation {
  if (readError)
    return {
      state: "unknown",
      label: "状态暂时无法确认",
      detail: "读取仪表盘失败，请刷新后查看最新统计。",
    };
  if (!data)
    return {
      state: "unknown",
      label: "尚无统计快照",
      detail: "正在等待仪表盘数据。",
    };
  if (!fresh)
    return {
      state: "unknown",
      label: "统计快照已过期",
      detail: "最近一分钟没有获得新快照，请刷新后查看。",
    };
  if (
    !data.proxy24h ||
    !Number.isFinite(data.proxy24h.total) ||
    data.proxy24h.total === 0
  ) {
    return {
      state: "unknown",
      label: "尚无调用记录",
      detail: "过去 24 小时没有可用于判断的调用记录。",
    };
  }
  if (data.proxy24h.failed > 0)
    return {
      state: "warning",
      label: "近期有失败记录",
      detail: "过去 24 小时出现过失败请求，可在使用日志中查看原因。",
    };
  return {
    state: "idle",
    label: "统计已更新",
    detail: "过去 24 小时的调用记录未出现失败。",
  };
}

export function updatePiStatus(
  status: UpdateCenterStatus | null,
  options: {
    readError: boolean;
    checking: boolean;
    working: boolean;
    taskStatus: string | null;
  },
): PiPresentation {
  if (options.readError)
    return {
      state: "unknown",
      label: "更新状态未知",
      detail: "暂时无法读取更新状态，请重新检查。",
    };
  if (!status)
    return {
      state: "unknown",
      label: "正在读取更新状态",
      detail: "等待本地运行时返回状态。",
    };
  const phases: Partial<Record<UpdateCenterStatus["updateState"], string>> = {
    checking: "正在检查更新",
    downloading: "正在下载更新",
    staging: "正在准备新版本",
    switching: "正在切换版本",
    restarting: "正在等待重启",
  };
  if (
    (options.working && options.taskStatus === "running") ||
    (status.runningTask && ["pending", "running"].includes(status.runningTask.status))
  )
    return {
      state: "working",
      label: status.restartPending ? "正在等待重启" : phases[status.updateState] || "正在执行更新任务",
      detail: "进度与具体步骤见下方任务日志。",
    };
  if (options.taskStatus === "failed" || status.updateState === "failed") {
    return {
      state: "error",
      label: "更新任务失败",
      detail: status.lastError || "请查看下方任务日志，确认失败原因。",
    };
  }
  if (status.updateState === "rolled_back")
    return {
      state: "warning",
      label: "已回滚版本",
      detail: "请核对当前版本，并查看下方任务日志。",
    };
  if (status.restartPending)
    return {
      state: "working",
      label: "正在等待重启",
      detail: "更新中心正在等待运行时确认。",
    };
  if (options.checking)
    return {
      state: "working",
      label: "正在检查更新",
      detail: "正在读取可用版本信息。",
    };
  if (phases[status.updateState] || options.working || status.runningTask)
    return {
      state: "working",
      label: phases[status.updateState] || "正在执行更新任务",
      detail: "进度与具体步骤见下方任务日志。",
    };
  if (status.updateState === "unsupported")
    return {
      state: "idle",
      label: "使用外部更新方式",
      detail: status.reason || "当前运行方式不支持应用内升级。",
    };
  // healthy 可能是上次升级的持久化结果，不反复触发成功动画。
  return {
    state: "idle",
    label: "更新中心待命",
    detail: "当前没有执行中的更新任务。",
  };
}
