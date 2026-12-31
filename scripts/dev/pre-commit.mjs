import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { FRAGMENT_DIR, runCli, selectFragmentPaths } from '../release/changelog-fragments.mjs';

export function fragmentCheckArgs(diff) {
  const files = selectFragmentPaths(diff.split('\0').filter(Boolean));
  // 不带路径的 check 会校验整个目录。
  return files.length ? ['check', ...files] : null;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const diff = execFileSync('git', [
    'diff', '--cached', '--name-only', '-z', '--no-renames', '--diff-filter=AMT', '--', FRAGMENT_DIR,
  ], { encoding: 'utf8' });
  const args = fragmentCheckArgs(diff);
  if (args) {
    // 部分暂存或按路径提交时只读本次提交的索引。
    process.exitCode = runCli(args, {
      read: path => execFileSync('git', ['cat-file', 'blob', ':' + path], { encoding: 'utf8' }),
    });
    if (process.exitCode) console.error('请修正片段格式并重新 git add。');
  }
}
