import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const hooksPath = '.githooks';

export function skipInstall(env) {
  return env.CI !== undefined || env.METAPI_SKIP_GIT_HOOKS === '1';
}

function git(...args) {
  return execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).replace(/\r?\n$/, '');
}

export function installGitHooks() {
  if (skipInstall(process.env) || !existsSync('.githooks/pre-commit')) return;
  try {
    // 避免在嵌套的打包目录中误改外层仓库。
    if (git('rev-parse', '--is-inside-work-tree') !== 'true' || git('rev-parse', '--show-prefix')) return;
    let current;
    try {
      current = git('config', '--get', 'core.hooksPath');
    } catch (error) {
      // 只有退出码 1 表示未设置，其他读取错误不能当作配置为空。
      if (error.status !== 1) throw error;
    }
    if (current === hooksPath) return;
    if (current !== undefined) {
      console.log('[prepare] 保留已有的 core.hooksPath=' + current);
      return;
    }
    git('config', 'core.hooksPath', hooksPath);
    console.log('[prepare] 已启用 .githooks');
  } catch (error) {
    console.warn('[prepare] 跳过 Git hooks 安装：' + error.message);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  installGitHooks();
}
