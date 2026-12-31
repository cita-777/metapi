import { createSerialQueue } from '../shared/async.js';

// 所有运行时设置写入共用同一条进程内队列。
export const serializeRuntimeSettingsWrite = createSerialQueue();
