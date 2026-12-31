import { execFileSync, spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

function hasWorkerOption(args) {
  for (const arg of args) {
    if (arg === '--') break;
    if (/^--(?:no-)?(?:maxWorkers|max-workers)(?:=|$)/.test(arg)) return true;
  }
  return false;
}

export function parseArgs([mode, ...args], defaultWorkers) {
  if (mode !== 'changed' && mode !== 'related') {
    throw new Error('请选择 changed 或 related 模式。');
  }
  const separator = args.indexOf('--');
  const files = separator < 0 ? args : args.slice(0, separator);
  const extra = separator < 0 ? [] : args.slice(separator + 1);
  if (mode === 'related' && (!files[0]?.trim() || files[0].startsWith('-'))) {
    throw new Error('请指定文件：npm run test:related -- <文件> [-- Vitest 参数]');
  }
  const workers = hasWorkerOption([...files, ...extra]) ? undefined : defaultWorkers;
  if (workers !== undefined && (!/^[1-9]\d*$/.test(workers) || !Number.isSafeInteger(Number(workers)))) {
    throw new Error('METAPI_TEST_WORKERS 必须是正整数。');
  }
  return { mode, files, extra, workers };
}

export function buildVitestArgs({ mode, files, extra, workers }, base) {
  // Vitest 4.1.12 实测：--changed <SHA> 包含分支提交、已暂存、未暂存和未被忽略的未跟踪文件。
  const command = mode === 'changed' ? ['run', '--changed', base] : ['related', '--run'];
  const limit = workers === undefined ? [] : [`--maxWorkers=${workers}`];
  return [...command, ...files, ...limit, ...extra];
}

export function vitestEnv(mode, env = process.env) {
  if (mode !== 'changed') return env;
  // Vitest 逐行读取 Git 输出，不会把八进制转义还原成文件名。只调整子进程，保留已有配置。
  const index = Number(env.GIT_CONFIG_COUNT ?? 0);
  return {
    ...env,
    GIT_CONFIG_COUNT: String(index + 1),
    [`GIT_CONFIG_KEY_${index}`]: 'core.quotePath',
    [`GIT_CONFIG_VALUE_${index}`]: 'false',
  };
}

function mergeBase() {
  try {
    return execFileSync('git', ['merge-base', 'origin/main', 'HEAD'], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    throw new Error('无法找到与 origin/main 的合并基点，请先执行 git fetch origin main。');
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const options = parseArgs(process.argv.slice(2), process.env.METAPI_TEST_WORKERS);
    const base = options.mode === 'changed' ? mergeBase() : undefined;
    const vitest = resolve('node_modules/vitest/vitest.mjs');
    const result = spawnSync(process.execPath, [vitest, ...buildVitestArgs(options, base)], {
      stdio: 'inherit', env: vitestEnv(options.mode),
    });
    if (result.error) throw result.error;
    process.exitCode = result.status ?? 1;
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
