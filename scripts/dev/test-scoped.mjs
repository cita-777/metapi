import { execFileSync, spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { requireProjectNode } from './node-version-check.mjs';

export function parseArgs([mode, ...args], workers) {
  if (mode !== 'changed' && mode !== 'related') {
    throw new Error('请选择 changed 或 related 模式。');
  }
  const separator = args.indexOf('--');
  const files = separator < 0 ? args : args.slice(0, separator);
  const extra = separator < 0 ? [] : args.slice(separator + 1);
  if (mode === 'related' && (!files[0]?.trim() || files[0].startsWith('-'))) {
    throw new Error('请指定文件：npm run test:related -- <文件> [-- Vitest 参数]');
  }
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
    requireProjectNode(`test:${process.argv[2]}`, process.argv.slice(3));
    const options = parseArgs(process.argv.slice(2), process.env.METAPI_TEST_WORKERS);
    const base = options.mode === 'changed' ? mergeBase() : undefined;
    const vitest = resolve('node_modules/vitest/vitest.mjs');
    const result = spawnSync(process.execPath, [vitest, ...buildVitestArgs(options, base)], { stdio: 'inherit' });
    if (result.error) throw result.error;
    process.exitCode = result.status ?? 1;
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
