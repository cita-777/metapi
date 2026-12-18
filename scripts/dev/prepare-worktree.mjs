import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  constants, copyFileSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync,
} from 'node:fs';
import { dirname, join, win32 } from 'node:path';
import { pathToFileURL } from 'node:url';
import { requireProjectNode } from './node-version-check.mjs';

export function parseIncludes(text) {
  return text.split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith('#'));
}

export function includeParts(file) {
  const parts = file.split(/[\\/]/);
  // 同时防止 Windows 盘符、父目录以及 Windows 会截掉的尾点和空格。
  if (win32.isAbsolute(file) || file.includes(':') || parts.some(part => !part || /[. ]$/.test(part))) {
    throw new Error(`.worktreeinclude 路径不安全：${file}`);
  }
  return parts;
}

function checkedPath(root, parts) {
  let path = root;
  for (const part of parts) {
    path = join(path, part);
    if (lstatSync(path, { throwIfNoEntry: false })?.isSymbolicLink()) {
      throw new Error(`禁止通过软链接复制：${parts.join('/')}`);
    }
  }
  return path;
}

export function copyIncludedFile(main, current, file) {
  const parts = includeParts(file);
  const source = checkedPath(main, parts);
  const target = checkedPath(current, parts);
  const stat = lstatSync(source, { throwIfNoEntry: false });
  if (!stat) return '跳过（源文件不存在）';
  if (!stat.isFile()) throw new Error(`只能复制普通文件：${file}`);
  mkdirSync(dirname(target), { recursive: true });
  try {
    copyFileSync(source, target, constants.COPYFILE_EXCL);
    return '已复制';
  } catch (error) {
    if (error.code === 'EEXIST') return '跳过（目标已存在）';
    throw error;
  }
}

export function copyWorktreeFiles(current = process.cwd()) {
  const list = execFileSync('git', ['worktree', 'list', '--porcelain', '-z'], { cwd: current, encoding: 'utf8' });
  const first = list.split('\0', 1)[0];
  if (!first.startsWith('worktree ')) throw new Error('找不到主检出。');
  const main = realpathSync(first.slice('worktree '.length));
  if (main === realpathSync(current)) {
    console.log('当前是主检出，跳过复制。');
    return;
  }
  const include = checkedPath(current, ['.worktreeinclude']);
  for (const file of parseIncludes(readFileSync(include, 'utf8'))) {
    console.log(`${file}：${copyIncludedFile(main, current, file)}`);
  }
}

export function dependencyFingerprint(lockfile, major, platform, arch) {
  return createHash('sha256').update(JSON.stringify([major, platform, arch])).update(lockfile).digest('hex');
}

function installDependencies(major, npmExecPath) {
  const fingerprint = dependencyFingerprint(readFileSync('package-lock.json'), major, process.platform, process.arch);
  const stamp = checkedPath(process.cwd(), ['node_modules', '.metapi-worktree-fingerprint']);
  if (lstatSync(stamp, { throwIfNoEntry: false }) && readFileSync(stamp, 'utf8').trim() === fingerprint) {
    console.log('依赖指纹一致，跳过 npm ci。');
    return;
  }
  console.log('依赖指纹缺失或已变化，执行 npm ci。');
  if (npmExecPath) execFileSync(process.execPath, [npmExecPath, 'ci'], { stdio: 'inherit' });
  else execFileSync('npm', ['ci'], { stdio: 'inherit' });
  writeFileSync(stamp, fingerprint + '\n');
}

// 仅在 npm ci 完成后加载项目依赖。better-sqlite3 在构造数据库时才加载原生模块。
export async function ensureNativeModule({ npmExecPath, dryRun = false } = {}) {
  const { tsImport } = await import('tsx/esm/api');
  const { isNodeModuleVersionMismatch, buildBetterSqliteRebuildCommand } =
    await tsImport('../../src/server/nativeModuleGuard.ts', import.meta.url);
  const { default: Database } = await import('better-sqlite3');
  const probe = () => new Database(':memory:').close();
  try {
    probe();
  } catch (error) {
    if (!isNodeModuleVersionMismatch(error)) throw error;
    const { command, args } = buildBetterSqliteRebuildCommand({ npmExecPath });
    console.log(`better-sqlite3 ABI 不匹配（${process.version}，ABI ${process.versions.modules}）：${command} ${args.join(' ')}`);
    if (dryRun) return;
    execFileSync(command, args, { stdio: 'inherit' });
    probe();
  }
  console.log(`better-sqlite3 ABI ${process.versions.modules} 检查通过。`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const major = requireProjectNode('setup:worktree');
    copyWorktreeFiles();
    const npmExecPath = process.env.npm_execpath || (process.platform === 'win32'
      ? join(dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js')
      : undefined);
    installDependencies(major, npmExecPath);
    await ensureNativeModule({ npmExecPath });
  } catch (error) {
    console.error(error.message);
    process.exitCode = error.status || 1;
  }
}
