import './isolatedDb.js';
import { switchRuntimeDatabase } from '../db/index.js';
import { registerAdminRpc } from '../trpc/index.js';
import { createRouteApp } from './tempDb.js';

export { db, schema } from '../db/index.js';

export async function createAdminRpcApp() {
  // 收集用例时只打开内存库，等临时目录就绪后再切到文件库并执行迁移。
  await switchRuntimeDatabase('sqlite', '');
  return createRouteApp(registerAdminRpc);
}
