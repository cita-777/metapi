// npm run release:preflight -- <版本号> [--branch <发版分支>]
// 打 tag 之前的只读检查，输出 pass / stop / needs a human 结论表，有 stop 时以 1 退出。
// 不 fetch、不创建 tag：远端状态只用 git ls-remote 和 gh run list 查询。
// “改动路径 → gate”只来自发版安全规范里的机器可读表格，这里不另存路径表。
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { compareReleaseVersions, parseReleaseVersion } from '../runtime/update-contract.mjs';
import { listFragmentFiles, releaseNotesPath } from './changelog-fragments.mjs';
import { resolveReleaseTarget } from './validate-release.mjs';

export const GATE_SPEC_PATH = '.trellis/spec/backend/release-upgrade-safety.md';
export const PASS = 'pass';
export const STOP = 'stop';
export const HUMAN = 'needs a human';

// 这笔迁移从未登记进 journal：列由 src/server/db/index.ts 的兼容逻辑补齐，
// src/server/db/schemaContract.ts 生成契约时仍会读取它。不要再新增例外。
export const LEGACY_UNJOURNALED_MIGRATIONS = ['0005_proxy_log_billing_details'];

const GATE_BEGIN = '<!-- release-gates:begin -->';
const GATE_END = '<!-- release-gates:end -->';
const GATE_ID = /^`([a-z][a-z0-9-]*)`$/;
const CI_WORKFLOW = 'CI';
const CI_FIELDS = 'databaseId,workflowName,event,status,conclusion,createdAt,url';
const FAILED_CONCLUSIONS = new Set(['failure', 'timed_out', 'startup_failure']);
const SETTLED_CONCLUSIONS = new Set(['success', 'skipped', 'neutral']);
const VERSIONED_FILES = new Set(['package.json', 'package-lock.json']);
const MIGRATION_TAG = /^[a-zA-Z0-9_-]+$/;
const RELEASED_SQL = /^drizzle\/[^/]+\.sql$/;

const describeError = (error) => (error instanceof Error ? error.message : String(error ?? ''));
const short = (sha) => String(sha).trim().slice(0, 10);
const sample = (items, limit = 3) => `${items.slice(0, limit).join('、')}${items.length > limit ? ' 等' : ''}`;
// 外部命令的报错可能带有含凭据的远端地址，打印前去掉。
const redact = (text) => String(text).replace(/\/\/[^/\s@]+@/g, '//');
const firstLine = (text) => redact(String(text ?? '').split('\n').map((line) => line.trim()).find(Boolean) ?? '').slice(0, 200);
const failureReason = (result) => firstLine(result.stderr) || firstLine(describeError(result.error)) || `退出码 ${result.status}`;
const succeeded = (result) => !result.error && result.status === 0;

function splitTableRow(line) {
  if (!line.startsWith('|') || !line.endsWith('|') || line.length < 2) return null;
  return line.slice(1, -1).split('|').map((cell) => cell.trim());
}

function isValidGlob(glob) {
  return /^[A-Za-z0-9._*/-]+$/.test(glob)
    && glob.split('/').every((segment) => segment !== '' && segment !== '.' && segment !== '..'
      && (segment === '**' || !segment.includes('**')));
}

/**
 * 解析规范里 release-gates 标记之间的三列表格。格式不对就抛错：这张表是唯一来源，不能静默跳过。
 * @returns {{ id: string, name: string, globs: string[], stableOnly?: boolean }[]}
 */
export function parseReleaseGates(markdown) {
  const begin = markdown.indexOf(GATE_BEGIN);
  const end = markdown.indexOf(GATE_END);
  if (begin < 0 || end < begin) throw new Error(`没有找到 ${GATE_BEGIN} 和 ${GATE_END} 之间的 gate 表`);
  const lines = markdown.slice(begin + GATE_BEGIN.length, end).split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const [header = '', separator = '', ...rows] = lines;
  if (splitTableRow(header)?.length !== 3 || !/^\|(?:\s*:?-{3,}:?\s*\|){3}$/.test(separator)) {
    throw new Error('gate 表必须是三列：Gate、名称、触发路径');
  }
  const gates = [];
  for (const row of rows) {
    const cells = splitTableRow(row);
    const id = cells?.length === 3 ? GATE_ID.exec(cells[0])?.[1] : undefined;
    const globs = id ? [...cells[2].matchAll(/`([^`]+)`/g)].map((match) => match[1]) : [];
    const leftover = id ? cells[2].replace(/`[^`]+`/g, '').replace(/[\s、]+/g, '') : '';
    const stableOnly = id === 'live-e2e';
    const validTrigger = stableOnly ? cells[2] === '`@stable`' : globs.length > 0 && globs.every(isValidGlob);
    if (!id || !cells[1] || leftover !== '' || !validTrigger) {
      throw new Error(`gate 表的这一行格式不对：${row}`);
    }
    if (gates.some((gate) => gate.id === id)) throw new Error(`gate 重复：${id}`);
    gates.push(stableOnly ? { id, name: cells[1], globs: [], stableOnly } : { id, name: cells[1], globs });
  }
  if (gates.length === 0) throw new Error('gate 表没有任何 gate');
  return gates;
}

/** `*` 只匹配同一级目录内的字符，`**` 匹配任意多级目录；区分大小写，也匹配以点开头的文件。 */
export function globToRegExp(glob) {
  let source = '';
  for (let index = 0; index < glob.length; index += 1) {
    const char = glob[index];
    if (char !== '*') {
      source += char.replace(/[.+?^${}()|[\]\\]/g, '\\$&');
    } else if (glob[index + 1] !== '*') {
      source += '[^/]*';
    } else if (glob[index + 2] === '/') {
      source += '(?:[^/]+/)*';
      index += 2;
    } else {
      source += '.*';
      index += 1;
    }
  }
  return new RegExp(`^${source}$`);
}

export function matchGates(gates, paths) {
  return gates.map((gate) => {
    const patterns = gate.globs.map(globToRegExp);
    return { ...gate, matched: paths.filter((path) => patterns.some((pattern) => pattern.test(path))) };
  });
}

/**
 * 上一个 tag：已合入 HEAD、版本低于目标的最高 tag。正式版只和正式版比较，
 * 开发版可以以更早的开发版为基线。v1.0 这类不规范的旧 tag 不参与。
 */
export function selectBaselineTag(tags, target, { includeDev = false } = {}) {
  let best = null;
  for (const tag of tags) {
    const parsed = parseReleaseVersion(tag);
    if (!parsed || tag !== `v${parsed.normalized}`) continue;
    if (!includeDev && target.channel === 'stable' && parsed.channel !== 'stable') continue;
    if (compareReleaseVersions(parsed, target.version) >= 0) continue;
    if (!best || compareReleaseVersions(parsed, best.parsed) > 0) best = { tag, parsed };
  }
  return best?.tag ?? null;
}

/**
 * 收集迁移基线：上一个正式版 tag，以及该正式版之后、目标版本之前的全部已发布 dev tag。
 */
export function selectMigrationBaselineTags(tags, target) {
  const stableBaseline = selectBaselineTag(tags, { version: target.version, channel: 'stable' });
  const stableParsed = stableBaseline ? parseReleaseVersion(stableBaseline) : null;
  const devEntries = [];
  for (const tag of tags) {
    const parsed = parseReleaseVersion(tag);
    if (!parsed || tag !== `v${parsed.normalized}` || parsed.channel === 'stable') continue;
    if (compareReleaseVersions(parsed, target.version) >= 0) continue;
    if (stableParsed && compareReleaseVersions(parsed, stableParsed) <= 0) continue;
    devEntries.push({ tag, parsed });
  }
  devEntries.sort((a, b) => compareReleaseVersions(a.parsed, b.parsed));
  return [...(stableBaseline ? [stableBaseline] : []), ...devEntries.map((entry) => entry.tag)];
}

/** 解析 `git diff --name-status --no-renames -z` 的输出。 */
export function parseNameStatus(output) {
  const tokens = output.split('\0');
  const changes = [];
  for (let index = 0; index + 1 < tokens.length && tokens[index] !== ''; index += 2) {
    changes.push({ status: tokens[index][0], path: tokens[index + 1] });
  }
  return changes;
}

function withoutRootVersions(text) {
  const data = JSON.parse(text);
  delete data.version;
  const rootPackage = data.packages?.[''];
  if (rootPackage && typeof rootPackage === 'object') delete rootPackage.version;
  return JSON.stringify(data);
}

/** release:prepare 只改根版本号；这类改动不应触发依赖相关的 gate。 */
export function isVersionOnlyChange(before, after) {
  try {
    return withoutRootVersions(before) === withoutRootVersions(after);
  } catch {
    return false;
  }
}

/** journal 与 drizzle/*.sql 必须一一对应，idx 从 0 连续递增。 */
export function checkMigrationJournal(journal, sqlNames) {
  if (!Array.isArray(journal?.entries)) return ['drizzle/meta/_journal.json 缺少 entries'];
  const problems = [];
  const tags = new Set();
  journal.entries.forEach((entry, index) => {
    const tag = entry?.tag;
    if (typeof tag !== 'string' || !MIGRATION_TAG.test(tag)) {
      problems.push(`journal 第 ${index} 项的 tag 无效`);
      return;
    }
    if (entry.idx !== index) problems.push(`${tag} 的 idx 是 ${entry.idx}，应为 ${index}`);
    if (tags.has(tag)) problems.push(`${tag} 重复登记`);
    tags.add(tag);
    if (!sqlNames.includes(`${tag}.sql`)) problems.push(`journal 登记了 ${tag}，但缺少 drizzle/${tag}.sql`);
  });
  for (const name of sqlNames) {
    const tag = name.replace(/\.sql$/, '');
    if (!tags.has(tag) && !LEGACY_UNJOURNALED_MIGRATIONS.includes(tag)) problems.push(`drizzle/${name} 没有登记到 journal`);
  }
  return problems;
}

/** 已发布的迁移只能追加：上一个 tag 的迁移序列必须是当前序列的前缀，旧 SQL 不能改动或删除。 */
export function checkReleasedMigrations({ baseTags, headTags, changes }) {
  const problems = [];
  const index = baseTags.findIndex((tag, position) => headTags[position] !== tag);
  if (index >= 0) {
    problems.push(`上一个 tag 的第 ${index} 笔迁移 ${baseTags[index]} 在当前 journal 中变成了 ${headTags[index] ?? '（缺失）'}`);
  }
  for (const { status, path } of changes) {
    if (RELEASED_SQL.test(path) && status !== 'A') problems.push(`${path} 已发布，不能${status === 'D' ? '删除' : '修改'}`);
  }
  return problems;
}

/**
 * 按 workflow 取 HEAD 最近一次 push 运行。CI 失败为 stop；其他 workflow 失败只提示人工确认。
 * @param {{ workflowName: string, event: string, status: string, conclusion: string, createdAt: string, url: string }[]} runs
 */
export function evaluateCiRuns(runs) {
  const latest = new Map();
  for (const run of runs) {
    if (run?.event !== 'push' || typeof run.workflowName !== 'string') continue;
    const current = latest.get(run.workflowName);
    if (!current || String(run.createdAt) > String(current.createdAt)) latest.set(run.workflowName, run);
  }
  const ci = latest.get(CI_WORKFLOW);
  let ciRow;
  if (!ci) {
    ciRow = { verdict: HUMAN, detail: 'HEAD 没有 CI 的 push 运行记录。只改 docs/ 等文件的提交会被 paths-ignore 跳过，维护分支也不触发 push CI；请在 Actions 页面确认这个提交的检查结果' };
  } else if (ci.status !== 'completed') {
    ciRow = { verdict: HUMAN, detail: `CI 仍在运行（${ci.status}）：${ci.url}。结束后重新运行 preflight` };
  } else if (ci.conclusion === 'success') {
    ciRow = { verdict: PASS, detail: `CI push 运行成功：${ci.url}` };
  } else if (FAILED_CONCLUSIONS.has(ci.conclusion)) {
    ciRow = { verdict: STOP, detail: `CI push 运行结论为 ${ci.conclusion}：${ci.url}` };
  } else {
    ciRow = { verdict: HUMAN, detail: `CI push 运行结论为 ${ci.conclusion || '未知'}：${ci.url}。重新运行后再确认` };
  }
  const others = [...latest.values()].filter((run) => run.workflowName !== CI_WORKFLOW);
  const unsettled = others.filter((run) => run.status !== 'completed' || !SETTLED_CONCLUSIONS.has(run.conclusion));
  const othersRow = unsettled.length > 0
    ? { verdict: HUMAN, detail: unsettled.map((run) => `${run.workflowName} ${run.status === 'completed' ? run.conclusion : run.status}：${run.url}`).join('；') }
    : { verdict: PASS, detail: others.length > 0 ? `${others.map((run) => run.workflowName).join('、')} 已成功或跳过` : '没有其他 push workflow 运行' };
  return { ci: ciRow, others: othersRow };
}

const parseLsRemote = (output) => output.split('\n').filter(Boolean).map((line) => {
  const [sha = '', ref = ''] = line.split('\t');
  return { sha: sha.trim(), ref: ref.trim() };
});

const readJson = (root, path) => JSON.parse(readFileSync(resolve(root, path), 'utf8'));

export function defaultRun(command, args, { cwd } = {}) {
  const result = spawnSync(command, args, {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0', GH_PROMPT_DISABLED: '1' },
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 120_000,
  });
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '', error: result.error };
}

/**
 * 逐项检查并返回结论表。git 和 gh 通过 run 注入，测试不需要真实仓库。
 * @param {{ input: string, root?: string, branch?: string, run?: typeof defaultRun }} options
 */
export function runPreflight({ input, root = process.cwd(), branch = 'main', run = defaultRun }) {
  const rows = [];
  const add = (verdict, item, detail) => rows.push({ verdict, item, detail });
  const result = (extra) => ({ rows, branch, exitCode: rows.some((row) => row.verdict === STOP) ? 1 : 0, ...extra });

  let target;
  try {
    target = resolveReleaseTarget(input);
  } catch (error) {
    add(STOP, '版本号', describeError(error));
    return result({ target: null, head: null, baseline: null });
  }
  const { tag, version } = target;
  const stable = target.channel === 'stable';
  add(PASS, '版本号', `${tag}（${stable ? '正式版' : '开发版'}）`);

  const exec = (command, args) => run(command, args, { cwd: root });
  const git = (args) => {
    const outcome = exec('git', args);
    if (!succeeded(outcome)) throw new Error(`git ${args.join(' ')} 失败：${failureReason(outcome)}`);
    return outcome.stdout;
  };
  const check = (item, body) => {
    try {
      body();
    } catch (error) {
      add(STOP, item, `检查出错：${firstLine(describeError(error))}`);
    }
  };

  let head;
  try {
    head = git(['rev-parse', '--verify', 'HEAD^{commit}']).trim();
  } catch (error) {
    add(STOP, '仓库', firstLine(describeError(error)));
    return result({ target, head: null, baseline: null });
  }

  check('版本号同步', () => {
    const pkg = readJson(root, 'package.json');
    const lock = readJson(root, 'package-lock.json');
    const wrong = [
      ['package.json 的 version', pkg.version],
      ['package-lock.json 的 version', lock.version],
      ['package-lock.json 的 packages[""].version', lock.packages?.['']?.version],
    ].filter(([, value]) => value !== version);
    if (wrong.length === 0) add(PASS, '版本号同步', `package.json 与 package-lock.json 均为 ${version}`);
    else add(STOP, '版本号同步', `${wrong.map(([field, value]) => `${field} 为 ${value ?? '（缺失）'}`).join('，')}，应为 ${version}。先运行 npm run release:prepare -- ${version}`);
  });

  check('工作树', () => {
    const dirty = git(['status', '--porcelain', '--untracked-files=normal']).split('\n').filter(Boolean);
    if (dirty.length === 0) add(PASS, '工作树', '没有未提交的改动');
    else add(STOP, '工作树', `${dirty.length} 个文件有未提交的改动，例如 ${sample(dirty.map((line) => line.slice(3)))}`);
  });

  check('本地 tag', () => {
    const local = exec('git', ['rev-parse', '-q', '--verify', `refs/tags/${tag}`]);
    if (local.error || (local.status !== 0 && local.status !== 1)) throw new Error(failureReason(local));
    if (local.status === 0) add(STOP, '本地 tag', `本地已有 ${tag}，这个版本号已经用过`);
    else add(PASS, '本地 tag', `本地没有 ${tag}`);
  });

  check('远端 tag', () => {
    const remote = exec('git', ['ls-remote', '--tags', 'origin', `refs/tags/${tag}`]);
    if (!succeeded(remote)) add(HUMAN, '远端 tag', `无法查询 origin：${failureReason(remote)}。请在 GitHub 上确认没有 ${tag}`);
    else if (parseLsRemote(remote.stdout).some(({ ref }) => ref === `refs/tags/${tag}` || ref === `refs/tags/${tag}^{}`)) add(STOP, '远端 tag', `origin 上已有 ${tag}`);
    else add(PASS, '远端 tag', `origin 上没有 ${tag}`);
  });

  check('分支同步', () => {
    const item = '分支同步';
    const local = exec('git', ['rev-parse', '-q', '--verify', `refs/heads/${branch}^{commit}`]);
    const localSha = succeeded(local) ? local.stdout.trim() : '';
    if (!localSha) return add(STOP, item, `本地没有 ${branch} 分支`);
    if (localSha !== head) return add(STOP, item, `HEAD（${short(head)}）不是 ${branch}（${short(localSha)}）。切换到 ${branch} 后再运行`);
    const remote = exec('git', ['ls-remote', '--heads', 'origin', `refs/heads/${branch}`]);
    if (!succeeded(remote)) return add(HUMAN, item, `无法查询 origin：${failureReason(remote)}。请确认 ${branch} 已推送且与远端一致`);
    const remoteSha = parseLsRemote(remote.stdout).find(({ ref }) => ref === `refs/heads/${branch}`)?.sha;
    if (!remoteSha) return add(STOP, item, `origin 上没有 ${branch} 分支`);
    if (remoteSha === head) return add(PASS, item, `HEAD、${branch} 与 origin/${branch} 都是 ${short(head)}`);
    let detail = '本地还没有远端的提交，先运行 git fetch origin 再比较';
    if (succeeded(exec('git', ['cat-file', '-e', `${remoteSha}^{commit}`]))) {
      const [ahead = '?', behind = '?'] = git(['rev-list', '--left-right', '--count', `${head}...${remoteSha}`]).trim().split(/\s+/);
      detail = `本地领先 ${ahead} 个提交、落后 ${behind} 个`;
    }
    return add(STOP, item, `${branch}（${short(head)}）与 origin/${branch}（${short(remoteSha)}）不一致：${detail}`);
  });

  // 由服务端按 push 过滤：提交停在 main 上时 schedule、workflow_run 等运行会持续累积，可能把 push 运行挤出 --limit。
  const runs = exec('gh', ['run', 'list', '--commit', head, '--event', 'push', '--json', CI_FIELDS, '--limit', '100']);
  let parsedRuns = null;
  try {
    if (succeeded(runs)) parsedRuns = JSON.parse(runs.stdout);
  } catch {
    parsedRuns = null;
  }
  if (Array.isArray(parsedRuns)) {
    const { ci, others } = evaluateCiRuns(parsedRuns);
    add(ci.verdict, 'CI', ci.detail);
    add(others.verdict, '其他 push workflow', others.detail);
  } else {
    const why = runs.error?.code === 'ENOENT' ? '没有找到 gh 命令' : `gh 查询失败：${succeeded(runs) ? '输出不是 JSON 数组' : failureReason(runs)}`;
    add(HUMAN, 'CI', `${why}。请在 Actions 页面确认 ${short(head)} 的 CI push 运行成功`);
    add(HUMAN, '其他 push workflow', '无法查询，同上');
  }

  check('迁移登记', () => {
    const journal = readJson(root, 'drizzle/meta/_journal.json');
    const sqlNames = readdirSync(resolve(root, 'drizzle')).filter((name) => name.endsWith('.sql'));
    const problems = checkMigrationJournal(journal, sqlNames);
    if (problems.length > 0) add(STOP, '迁移登记', problems.join('；'));
    else add(PASS, '迁移登记', `journal 登记 ${journal.entries.length} 笔迁移，与 drizzle/*.sql 一一对应（已知例外 ${LEGACY_UNJOURNALED_MIGRATIONS.join('、')}）`);
  });

  let baseline = null;
  let migrationBaselines = [];
  let changes = null;
  check('上一个 tag', () => {
    const tags = git(['tag', '--merged', 'HEAD', '--list', 'v*']).split('\n').map((line) => line.trim()).filter(Boolean);
    baseline = selectBaselineTag(tags, target);
    migrationBaselines = selectMigrationBaselineTags(tags, target);
    if (!baseline) {
      add(HUMAN, '上一个 tag', `HEAD 上没有低于 ${tag} 的${stable ? '正式版 ' : ' '}tag，无法确定改动范围，gate 全部按触发处理`);
      return;
    }
    const all = parseNameStatus(git(['diff', '--name-status', '--no-renames', '-z', baseline, 'HEAD']));
    const versionOnly = all.filter(({ status, path }) => status === 'M' && VERSIONED_FILES.has(path)
      && isVersionOnlyChange(git(['show', `${baseline}:${path}`]), git(['show', `HEAD:${path}`])));
    changes = all.filter((change) => !versionOnly.includes(change));
    const note = versionOnly.length > 0 ? `；${versionOnly.map(({ path }) => path).join('、')} 只改了版本号，不计入` : '';
    add(PASS, '上一个 tag', `${baseline}，此后有 ${changes.length} 个文件改动${note}`);
  });

  if (migrationBaselines.length > 0) {
    check('已发布迁移', () => {
      const tagsOf = (text) => JSON.parse(text).entries.map((entry) => entry.tag);
      const headTags = tagsOf(git(['show', 'HEAD:drizzle/meta/_journal.json']));
      const problems = [];
      for (const ref of migrationBaselines) {
        const refChanges = ref === baseline && changes
          ? changes
          : parseNameStatus(git(['diff', '--name-status', '--no-renames', '-z', ref, 'HEAD']));
        problems.push(...checkReleasedMigrations({
          baseTags: tagsOf(git(['show', `${ref}:drizzle/meta/_journal.json`])),
          headTags,
          changes: refChanges,
        }));
      }
      if (problems.length > 0) add(STOP, '已发布迁移', problems.join('；'));
      else add(PASS, '已发布迁移', `${migrationBaselines.join('、')} 的迁移序列是当前序列的前缀，旧迁移 SQL 没有改动`);
    });
  } else {
    add(HUMAN, '已发布迁移', '没有可对比的上一个 tag，请人工确认没有改写已发布的迁移');
  }

  check('发布说明', () => {
    const notesPath = releaseNotesPath(version);
    const { files } = listFragmentFiles(root);
    const hasNotes = existsSync(resolve(root, notesPath));
    if (hasNotes && stable && files.length > 0) {
      add(HUMAN, '发布说明', `${notesPath} 已存在，但 changelog.d 还有 ${files.length} 个片段不会进入本次说明：${sample(files)}`);
    } else if (hasNotes) {
      add(PASS, '发布说明', stable ? `${notesPath} 已存在` : `${notesPath} 已存在；开发版保留 ${files.length} 个片段，留给正式版合成`);
    } else if (files.length > 0) {
      add(HUMAN, '发布说明', `还没有 ${notesPath}，有 ${files.length} 个片段待合成。先运行 npm run release:prepare -- ${version}，否则草稿只有 GitHub 生成的 PR 列表`);
    } else {
      add(STOP, '发布说明', `既没有 ${notesPath}，也没有待合成的片段。手写发布说明后再打 tag`);
    }
  });

  let gates = [];
  try {
    gates = parseReleaseGates(readFileSync(resolve(root, GATE_SPEC_PATH), 'utf8'));
  } catch (error) {
    add(STOP, 'gate 表', `${GATE_SPEC_PATH}：${firstLine(describeError(error))}`);
  }
  for (const gate of matchGates(gates, changes?.map(({ path }) => path) ?? [])) {
    const item = `gate：${gate.name}（${gate.id}）`;
    if (gate.stableOnly) {
      if (stable) add(HUMAN, item, '正式版打 tag 前在本机运行 npm run e2e:live，人工确认报告结论');
      continue;
    }
    const howTo = `按 ${GATE_SPEC_PATH} 的 ${gate.id} 小节执行并记录结论`;
    if (!changes) add(HUMAN, item, `改动范围未知，按触发处理。${howTo}`);
    else if (gate.matched.length > 0) add(HUMAN, item, `${gate.matched.length} 个改动文件命中，例如 ${sample(gate.matched)}。${howTo}`);
    else add(PASS, item, '没有命中的改动文件');
  }

  return result({ target, head, baseline });
}

const escapeCell = (text) => String(text).replace(/\r?\n/g, ' ').replaceAll('|', '\\|');

export function formatReport({ rows, target, head, branch }) {
  const lines = [];
  if (target) lines.push(`release:preflight ${target.tag}，发版分支 ${branch}${head ? `，HEAD ${short(head)}` : ''}`, '');
  lines.push('| 结论 | 检查项 | 说明 |', '| --- | --- | --- |');
  for (const row of rows) lines.push(`| ${row.verdict} | ${escapeCell(row.item)} | ${escapeCell(row.detail)} |`);
  const count = (verdict) => rows.filter((row) => row.verdict === verdict).length;
  const stops = count(STOP);
  const humans = count(HUMAN);
  let advice = `全部 pass，可以打 tag ${target?.tag ?? ''}`.trim();
  if (stops > 0) advice = '有 stop 项：修复后重新运行，不要打 tag';
  else if (humans > 0) advice = `没有 stop。打 tag 前逐项确认 needs a human，gate 的命令和通过标准见 ${GATE_SPEC_PATH}`;
  lines.push('', `结论：stop ${stops} 项，needs a human ${humans} 项，pass ${count(PASS)} 项。${advice}`);
  return lines;
}

const USAGE = '用法：npm run release:preflight -- <版本号> [--branch <发版分支，默认 main>]';
const BRANCH_NAME = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/;

function parseArgs(args) {
  const positional = [];
  let branch = 'main';
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === '--branch') branch = args[++index] ?? '';
    else if (arg.startsWith('--branch=')) branch = arg.slice('--branch='.length);
    else if (arg.startsWith('-')) return null;
    else positional.push(arg);
  }
  if (positional.length !== 1 || !BRANCH_NAME.test(branch) || branch.includes('..') || branch.endsWith('/')) return null;
  return { input: positional[0], branch };
}

/** CLI 入口，返回退出码：0 没有 stop，1 有 stop，2 用法错误。 */
export function runCli(args, { root = process.cwd(), run = defaultRun, log = console.log, error = console.error } = {}) {
  const options = parseArgs(args);
  if (!options) {
    error(USAGE);
    return 2;
  }
  const report = runPreflight({ ...options, root, run });
  for (const line of formatReport(report)) log(line);
  return report.exitCode;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = runCli(process.argv.slice(2));
}
