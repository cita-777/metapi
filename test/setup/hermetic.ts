import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeEach, expect } from 'vitest';

// CI 的 live schema 任务显式提供连接串和跳过开关，不能继承普通服务的 DB_URL。
const parity = new Set([
  'DB_PARITY_MYSQL_URL', 'DB_PARITY_POSTGRES_URL', 'DB_PARITY_SQLITE', 'DB_PARITY_SKIP_LIVE_SCHEMA',
]);
// 切换测试库时只读取当前仓库的迁移，不将版本写入宿主的更新目录。
for (const name of Object.keys(process.env)) {
  if (parity.has(name)) continue;
  if (/^(OPENAI|ANTHROPIC|GEMINI|DB)_|(?:^|_)(API_KEY|TOKEN|SECRET|PASSWORD)$/i.test(name)
    || /^(SYSTEM_PROXY_URL|WEBHOOK_URL|BARK_URL|SERVERCHAN_KEY|SMTP_PASS)$/i.test(name)
    || /^(METAPI_RELEASE_ROOT|UPDATE_CENTER_RUNTIME_DIR)$/i.test(name)) {
    delete process.env[name];
  }
}

// setupFiles 每个文件执行一次，即便 worker 被复用也不共用 SQLite 和迁移记录。
const directory = mkdtempSync(join(tmpdir(), `metapi-vitest-${process.env.VITEST_POOL_ID}-`));
process.env.DATA_DIR = directory;
// config.ts 静态导入 dotenv/config，不能让它从工作树 .env 恢复已删除的变量。
process.env.DOTENV_CONFIG_PATH = join(directory, '.env');
// Docker 场景把 process.env 传给多次启动的子进程。只在同一用例内共享迁移高水位。
if (expect.getState().testPath?.endsWith('docker-runner.test.ts')) {
  beforeEach(() => {
    process.env.DATA_DIR = mkdtempSync(join(directory, 'runtime-'));
  });
}
afterAll(() => rmSync(directory, { recursive: true, force: true }));
