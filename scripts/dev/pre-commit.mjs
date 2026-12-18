import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { requireProjectNode } from './node-version-check.mjs';
import { FRAGMENT_DIR, runCli, selectFragmentPaths } from '../release/changelog-fragments.mjs';

export function fragmentCheckArgs(diff) {
  const files = selectFragmentPaths(diff.split('\0').filter(Boolean));
  // 不带路径的 check 会校验整个目录。
  return files.length ? ['check', ...files] : null;
}

function checkFragments() {
  const diff = execFileSync('git', [
    'diff', '--cached', '--name-only', '-z', '--no-renames', '--diff-filter=AMT', '--', FRAGMENT_DIR,
  ], { encoding: 'utf8' });
  const args = fragmentCheckArgs(diff);
  if (!args) return '跳过（无暂存片段）';

  // 部分暂存时只读索引里的正文，保留 Git 为本次提交指定的 GIT_INDEX_FILE。
  const status = runCli(args, {
    read: (path) => execFileSync('git', ['cat-file', 'blob', ':' + path], { encoding: 'utf8' }),
  });
  if (status !== 0) throw new Error('请修正片段格式并重新 git add。');
}

function checkDrift() {
  // 与 npm run repo:drift-check 共用入口。它扫描整个工作树，未暂存的改动也会影响结果。
  try {
    execFileSync(process.execPath, ['--import', 'tsx', 'scripts/dev/repo-drift-check.ts'], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'],
    });
  } catch (error) {
    if (error.stdout) console.error(error.stdout.split('\nTracked debt:')[0].trimEnd());
    throw new Error('请运行 npm run repo:drift-check，修复工作树中的违规后重新提交。');
  }
}

function timed(name, check) {
  const start = performance.now();
  let result = '失败';
  try {
    result = check() ?? '通过';
  } finally {
    console.log(`[pre-commit] ${name} ${result} (${Math.round(performance.now() - start)} ms)`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    timed('Node.js', () => { requireProjectNode(); });
    timed('repo:drift-check', checkDrift);
    timed('changelog', checkFragments);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
