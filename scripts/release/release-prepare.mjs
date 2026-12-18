// npm run release:prepare -- <版本号> [--dry-run]
// 把 changelog.d 片段合成为 docs/releases/v<版本>.md，删除已合入的片段，
// 并同步 package.json 与 package-lock.json 的根版本号。所有检查都在写入之前完成。
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { compareReleaseVersions } from '../runtime/update-contract.mjs';
import { collectFragments, composeReleaseNotes, countEntries, releaseNotesPath, reportProblems } from './changelog-fragments.mjs';
import { resolveReleaseTarget } from './validate-release.mjs';

const formatJson = (value) => `${JSON.stringify(value, null, 2)}\n`;

function parseCanonicalJson(text, file) {
  const data = JSON.parse(text);
  if (formatJson(data) !== text) throw new Error(`${file} 不是 npm 默认的两空格缩进格式，拒绝改写，以免产生无关 diff`);
  return data;
}

/** 只改 package.json 的 version 字段，其余内容和键顺序保持不变。 */
export function setPackageVersion(text, version) {
  const data = parseCanonicalJson(text, 'package.json');
  data.version = version;
  return formatJson(data);
}

/** 只改 lockfile 根包的两处 version，不重新解析依赖。 */
export function setLockfileVersion(text, version) {
  const data = parseCanonicalJson(text, 'package-lock.json');
  const rootPackage = data.packages?.[''];
  if (!rootPackage || typeof rootPackage !== 'object') {
    throw new Error('package-lock.json 缺少 packages[""]，请先用 npm 7 及以上版本重新生成');
  }
  data.version = version;
  rootPackage.version = version;
  return formatJson(data);
}

/**
 * 计算本次发版要写入和删除的文件，不触碰磁盘。
 * 开发版只合成、不删除片段：同一批片段还要进入之后的正式版说明。
 * @param {{ input: string, fragments: { path: string, name: string, text: string }[], packageJsonText: string, packageLockText: string, exists: (path: string) => boolean }} options
 */
export function planRelease({ input, fragments, packageJsonText, packageLockText, exists }) {
  const target = resolveReleaseTarget(input);
  const currentVersion = JSON.parse(packageJsonText).version;
  const order = compareReleaseVersions(target.version, currentVersion);
  if (order === null) throw new Error(`package.json 当前版本无法解析：${currentVersion}`);
  if (order <= 0) throw new Error(`目标版本 ${target.version} 必须高于 package.json 当前版本 ${currentVersion}`);
  const notesPath = releaseNotesPath(target.version);
  if (exists(notesPath)) throw new Error(`${notesPath} 已存在。要补充内容请直接编辑它；要重新合成请先删除它`);
  if (fragments.length === 0) {
    throw new Error(`changelog.d/ 下没有待合成的片段。没有用户可见改动时可以手写 ${notesPath}，再手动同步版本号`);
  }
  const keepFragments = target.channel === 'development';
  return {
    target,
    currentVersion,
    notesPath,
    notes: composeReleaseNotes(fragments),
    counts: countEntries(fragments),
    fragments: fragments.map(({ path }) => path).sort(),
    removals: keepFragments ? [] : fragments.map(({ path }) => path).sort(),
    packageJson: setPackageVersion(packageJsonText, target.version),
    packageLock: setLockfileVersion(packageLockText, target.version),
  };
}

export function applyReleasePlan(root, plan) {
  const notesFile = resolve(root, plan.notesPath);
  mkdirSync(dirname(notesFile), { recursive: true });
  writeFileSync(notesFile, plan.notes, { flag: 'wx' });
  writeFileSync(resolve(root, 'package.json'), plan.packageJson);
  writeFileSync(resolve(root, 'package-lock.json'), plan.packageLock);
  for (const path of plan.removals) rmSync(resolve(root, path));
}

function summarize(plan, dryRun) {
  const counts = [...plan.counts].filter(([, count]) => count > 0).map(([name, count]) => `${name} ${count} 条`).join('、');
  const lines = [
    `${dryRun ? '将生成' : '已生成'} ${plan.notesPath}：${plan.fragments.length} 个片段，${counts}`,
    plan.removals.length > 0
      ? `${dryRun ? '将删除' : '已删除'}片段：${plan.removals.join('、')}`
      : '开发版保留全部片段，发布正式版时再统一合成并删除',
    `版本号：${plan.currentVersion} → ${plan.target.version}（package.json、package-lock.json）`,
  ];
  if (dryRun) lines.push('（--dry-run：没有写入任何文件）');
  else lines.push(`下一步：检查并补充 ${plan.notesPath}，提交后合入发版分支，再运行 npm run release:preflight -- ${plan.target.version}`);
  return lines;
}

const USAGE = '用法：npm run release:prepare -- <版本号> [--dry-run]';

/** CLI 入口，返回退出码：0 成功，1 检查失败（未写入任何文件），2 用法错误。 */
export function runCli(args, { root = process.cwd(), log = console.log, error = console.error } = {}) {
  const dryRun = args.includes('--dry-run');
  const positional = args.filter((arg) => arg !== '--dry-run');
  if (positional.length !== 1 || positional[0].startsWith('-')) {
    error(USAGE);
    return 2;
  }
  try {
    const { fragments, problems } = collectFragments(root);
    if (problems.length > 0) {
      reportProblems(problems, { log, error });
      error('片段校验失败，没有改动任何文件');
      return 1;
    }
    const plan = planRelease({
      input: positional[0],
      fragments,
      packageJsonText: readFileSync(resolve(root, 'package.json'), 'utf8'),
      packageLockText: readFileSync(resolve(root, 'package-lock.json'), 'utf8'),
      exists: (path) => existsSync(resolve(root, path)),
    });
    if (dryRun) log(`${plan.notes}`);
    else applyReleasePlan(root, plan);
    for (const line of summarize(plan, dryRun)) log(line);
    return 0;
  } catch (cause) {
    error(cause instanceof Error ? cause.message : String(cause));
    return 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = runCli(process.argv.slice(2));
}
