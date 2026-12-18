// changelog.d 片段的格式校验与合成。零依赖，只用 Node 内置模块：
// pre-commit hook、changelog workflow 和 release:prepare 共用这里的规则。
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { posix, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export const FRAGMENT_DIR = 'changelog.d';
export const FRAGMENT_README = 'README.md';
export const SECTIONS = ['新增', '变更', '修复'];
export const RELEASE_NOTES_DIR = 'docs/releases';

const FRAGMENT_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*\.md$/;
const HAN = /\p{Script=Han}/u;
// GitHub 渲染发布说明时会吞掉未知 HTML 标签；文档站会把 {{ }} 当作 Vue 模板。
const RAW_MARKUP = /<\/?[A-Za-z!]|\{\{/;
const AUTOLINK = /<https?:\/\/[^\s<>]+>/g;
const SECTION_LIST = SECTIONS.map((name) => `"### ${name}"`).join('、');
const README_HINT = `格式说明见 ${FRAGMENT_DIR}/${FRAGMENT_README}`;

export function releaseNotesPath(version) {
  return `${RELEASE_NOTES_DIR}/v${version}.md`;
}

/** 分支 `fix/foo` 对应片段 `fix-foo.md`。 */
export function fragmentNameForBranch(branch) {
  const name = String(branch ?? '').trim().replaceAll('/', '-');
  return name ? `${name}.md` : '';
}

function stripInlineCode(text) {
  let result = '';
  let index = 0;
  while (index < text.length) {
    if (text[index] === '\\' && index + 1 < text.length) {
      result += text[index] + text[index + 1];
      index += 2;
      continue;
    }
    if (text[index] !== '`') {
      result += text[index];
      index += 1;
      continue;
    }
    let openLen = 0;
    while (index + openLen < text.length && text[index + openLen] === '`') openLen += 1;
    let cursor = index + openLen;
    let closedAt = -1;
    while (cursor < text.length) {
      if (text[cursor] !== '`') {
        cursor += 1;
        continue;
      }
      let closeLen = 0;
      while (cursor + closeLen < text.length && text[cursor + closeLen] === '`') closeLen += 1;
      if (closeLen === openLen) {
        closedAt = cursor + closeLen;
        break;
      }
      cursor += closeLen;
    }
    if (closedAt >= 0) {
      index = closedAt;
    } else {
      result += text.slice(index, index + openLen);
      index += openLen;
    }
  }
  return result;
}

/**
 * 解析片段正文。只接受 `### 新增`、`### 变更`、`### 修复` 小节和以 `- ` 开头的条目；
 * 条目可以用至少两个空格缩进的续行换行，不支持嵌套列表。
 * @returns {{ sections: Map<string, string[]>, errors: { line: number, message: string }[] }}
 */
export function parseFragment(text) {
  const errors = [];
  const sections = new Map();
  const headingLines = new Map();
  let section = null;
  let entry = null;
  const lines = String(text).replace(/^\uFEFF/, '').replaceAll('\r\n', '\n').split('\n');

  const finishEntry = () => {
    if (!entry) return;
    const content = entry.lines.join('\n');
    const plain = stripInlineCode(content).replace(AUTOLINK, '');
    if (!HAN.test(plain)) errors.push({ line: entry.line, message: '条目要用中文写面向用户的描述' });
    if (RAW_MARKUP.test(plain)) {
      errors.push({ line: entry.line, message: '尖括号标签和 {{ 要放进反引号，否则发布说明会吞掉或误解析它们' });
    }
    sections.get(section).push(content);
    entry = null;
  };

  lines.forEach((line, index) => {
    const lineNumber = index + 1;
    if (line.trim() === '') {
      finishEntry();
      return;
    }
    if (line.startsWith('#')) {
      finishEntry();
      const match = /^### (\S.*?)\s*$/.exec(line);
      section = null;
      if (!match || !SECTIONS.includes(match[1])) {
        errors.push({ line: lineNumber, message: `只允许 ${SECTION_LIST} 三种小节标题` });
      } else if (sections.has(match[1])) {
        errors.push({ line: lineNumber, message: `小节 "### ${match[1]}" 重复，请合并到第 ${headingLines.get(match[1])} 行` });
      } else {
        section = match[1];
        sections.set(section, []);
        headingLines.set(section, lineNumber);
      }
      return;
    }
    if (/^- \S/.test(line)) {
      finishEntry();
      if (section) entry = { line: lineNumber, lines: [line.trimEnd()] };
      else errors.push({ line: lineNumber, message: '条目必须写在合法的小节标题下面' });
      return;
    }
    if (/^-\s*$/.test(line)) {
      errors.push({ line: lineNumber, message: '条目内容为空' });
      return;
    }
    if (/^\s*(?:[-*+]|\d+[.)])(?:\s|$)/.test(line)) {
      errors.push({ line: lineNumber, message: '条目只用顶格的 "- " 开头，不要嵌套或编号' });
      return;
    }
    if (entry && /^ {2,}\S/.test(line)) {
      entry.lines.push(line.trimEnd());
      return;
    }
    errors.push({ line: lineNumber, message: '只允许小节标题、以 "- " 开头的条目和缩进两格的续行' });
  });
  finishEntry();

  for (const [name, entries] of sections) {
    if (entries.length === 0) errors.push({ line: headingLines.get(name), message: `小节 "### ${name}" 没有条目` });
  }
  if (sections.size === 0 && errors.length === 0) {
    errors.push({ line: 1, message: `片段为空；至少写一个 ${SECTION_LIST} 小节` });
  }
  errors.sort((left, right) => left.line - right.line);
  return { sections, errors };
}

/** 校验文件名和正文。`name` 是不带目录的文件名。 */
export function validateFragment({ name, text }) {
  const errors = [];
  if (!FRAGMENT_NAME.test(name) || name === FRAGMENT_README) {
    errors.push({ line: 1, message: '文件名用分支名，斜杠换成横杠，例如 fix/foo 对应 fix-foo.md' });
  }
  errors.push(...parseFragment(text).errors);
  return errors;
}

/** 统计每个小节的条目数，供 release:prepare 输出摘要。 */
export function countEntries(fragments) {
  const counts = new Map(SECTIONS.map((name) => [name, 0]));
  for (const fragment of fragments) {
    for (const [name, entries] of parseFragment(fragment.text).sections) counts.set(name, counts.get(name) + entries.length);
  }
  return counts;
}

/**
 * 按 新增 / 变更 / 修复 合并片段。片段按文件名排序，保证结果可复现。
 * @param {{ name: string, text: string }[]} fragments
 */
export function composeReleaseNotes(fragments) {
  const ordered = [...fragments].sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0));
  const merged = new Map(SECTIONS.map((name) => [name, []]));
  for (const fragment of ordered) {
    const { sections, errors } = parseFragment(fragment.text);
    if (errors.length > 0) throw new Error(`${FRAGMENT_DIR}/${fragment.name}:${errors[0].line}: ${errors[0].message}`);
    for (const [name, entries] of sections) merged.get(name).push(...entries);
  }
  const blocks = [`<!-- 由 npm run release:prepare 从 ${ordered.length} 个 changelog 片段合成。发布前可以在前面补充更新亮点和升级说明。 -->`];
  for (const [name, entries] of merged) {
    if (entries.length > 0) blocks.push(`## ${name}\n\n${entries.join('\n')}`);
  }
  return `${blocks.join('\n\n')}\n`;
}

/** 从改动路径中挑出直接位于 changelog.d/ 下的片段，README 不算。 */
export function selectFragmentPaths(paths, { normalizeSeparators = false } = {}) {
  const mapped = normalizeSeparators ? paths.map((path) => path.replaceAll('\\', '/')) : paths;
  return [...new Set(mapped)].filter((path) => (
    posix.dirname(path) === FRAGMENT_DIR && path.endsWith('.md') && posix.basename(path) !== FRAGMENT_README
  )).sort();
}

/**
 * changelog workflow 的判定：PR 必须新增或修改至少一个片段，且不能引入 changelog.d/ 下的非法条目。
 * 片段名与分支不一致只提示，不失败，方便修正别人的片段。
 */
export function evaluatePullRequestFragments({ changedPaths = [], changedEntries, branch = '' }) {
  const entries = changedEntries ?? changedPaths.map((path) => ({ path, mode: '100644' }));
  const fragments = [];
  const problems = [];
  const seen = new Set();
  for (const entry of entries) {
    const path = entry.path;
    if (seen.has(path)) continue;
    seen.add(path);
    if (!path.startsWith(`${FRAGMENT_DIR}/`)) continue;
    const base = posix.basename(path);
    if (posix.dirname(path) === FRAGMENT_DIR && (base === FRAGMENT_README || base.startsWith('.'))) continue;
    if (posix.dirname(path) !== FRAGMENT_DIR) {
      problems.push({ path, line: 1, message: '片段目录不支持子目录' });
      continue;
    }
    if (!path.endsWith('.md')) {
      problems.push({ path, line: 1, message: '片段必须是 .md 文件' });
      continue;
    }
    if (entry.mode && entry.mode !== '100644' && entry.mode !== '100755') {
      problems.push({ path, line: 1, message: '片段必须是普通文件，不能是符号链接' });
      continue;
    }
    fragments.push(path);
  }
  fragments.sort();
  const expected = fragmentNameForBranch(branch);
  return {
    fragments,
    problems,
    expected: expected ? `${FRAGMENT_DIR}/${expected}` : '',
    missing: fragments.length === 0,
    nameMismatch: Boolean(expected) && fragments.length > 0 && !fragments.includes(`${FRAGMENT_DIR}/${expected}`),
  };
}

/** 列出待合成的片段（不含 README 和点文件），同时报告目录里不该出现的条目。 */
export function listFragmentFiles(root) {
  const directory = resolve(root, FRAGMENT_DIR);
  const files = [];
  const problems = [];
  let entries = [];
  try {
    entries = readdirSync(directory).sort();
  } catch (error) {
    if (error?.code === 'ENOENT') return { files, problems };
    throw error;
  }
  for (const entry of entries) {
    if (entry === FRAGMENT_README || entry.startsWith('.')) continue;
    const path = `${FRAGMENT_DIR}/${entry}`;
    if (statSync(resolve(directory, entry)).isDirectory()) problems.push({ path, line: 1, message: '片段目录不支持子目录' });
    else if (!entry.endsWith('.md')) problems.push({ path, line: 1, message: '片段必须是 .md 文件' });
    else files.push(path);
  }
  return { files, problems };
}

/**
 * 读取并校验指定片段。路径相对 root；README 会被跳过。
 * read 默认读工作树；pr 模式传入按 --head 版本读取的函数，保证校验的内容与比较的提交一致。
 */
export function checkFragmentFiles(
  root,
  paths,
  read = (path) => readFileSync(resolve(root, path), 'utf8'),
  { rawPaths = false } = {},
) {
  const fragments = [];
  const problems = [];
  for (const input of paths) {
    const path = rawPaths ? input : relative(root, resolve(root, input)).replaceAll('\\', '/');
    if (posix.dirname(path) !== FRAGMENT_DIR) {
      problems.push({ path, line: 1, message: `不是 ${FRAGMENT_DIR}/ 下的片段` });
      continue;
    }
    const name = posix.basename(path);
    if (name === FRAGMENT_README) continue;
    let text;
    try {
      text = read(path);
    } catch (error) {
      problems.push({ path, line: 1, message: `无法读取：${error?.code ?? error?.message ?? error}` });
      continue;
    }
    for (const error of validateFragment({ name, text })) problems.push({ path, ...error });
    fragments.push({ path, name, text });
  }
  return { fragments, problems };
}

/** 列出并校验 changelog.d/ 下的全部片段。 */
export function collectFragments(root) {
  const listed = listFragmentFiles(root);
  const checked = checkFragmentFiles(root, listed.files);
  return { fragments: checked.fragments, problems: [...listed.problems, ...checked.problems] };
}

const escapeCommandData = (value) => String(value).replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
const escapeCommandProperty = (value) => escapeCommandData(value).replaceAll(':', '%3A').replaceAll(',', '%2C');

/** 本地输出 `路径:行: 说明`；在 GitHub Actions 里另外输出行内注释。 */
export function reportProblems(problems, { log = console.log, error = console.error } = {}) {
  for (const problem of problems) {
    error(`${problem.path}:${problem.line}: ${problem.message}`);
    if (process.env.GITHUB_ACTIONS === 'true') {
      log(`::error file=${escapeCommandProperty(problem.path)},line=${problem.line}::${escapeCommandData(problem.message)}`);
    }
  }
}

class UsageError extends Error {}

function parseOptions(args, names) {
  const options = {};
  const rest = [];
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (!arg.startsWith('--')) {
      rest.push(arg);
      continue;
    }
    const name = arg.slice(2);
    if (!names.includes(name)) throw new UsageError(`未知参数：${arg}`);
    if (index + 1 >= args.length) throw new UsageError(`${arg} 需要一个值`);
    options[name] = args[++index];
  }
  return { options, rest };
}

const git = (root, args) => execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });

// -z 关闭路径转义，raw 输出同时带出目标文件 mode（区分普通文件与符号链接）并包含类型变更 T。
const gitChangedEntries = (root, base, head) => {
  const raw = git(root, ['diff', '--raw', '-z', '--no-renames', '--diff-filter=AMT', base, head]);
  const tokens = raw.split('\0');
  const entries = [];
  for (let index = 0; index + 1 < tokens.length; index += 2) {
    const meta = tokens[index];
    const path = tokens[index + 1];
    if (!meta || !path) continue;
    const mode = meta.trim().split(/\s+/)[1] ?? '';
    entries.push({ path, mode });
  }
  return entries;
};

function gitRevisionReader(root, revision) {
  return (path) => {
    try {
      return git(root, ['cat-file', 'blob', `${revision}:${path}`]);
    } catch {
      throw new Error(`${revision} 中没有这个文件`);
    }
  };
}

const USAGE = '用法：changelog-fragments.mjs check [片段...] | compose | pr --base <rev> [--head <rev>] [--branch <分支名>]';

/** CLI 入口，返回退出码：0 通过，1 校验失败，2 用法错误。 */
export function runCli(args, { root = process.cwd(), log = console.log, error = console.error, read } = {}) {
  const [command, ...rest] = args;
  const output = { log, error };
  try {
    if (command === 'check') {
      const { fragments, problems } = rest.length > 0 ? checkFragmentFiles(root, rest, read) : collectFragments(root);
      if (problems.length > 0) {
        reportProblems(problems, output);
        error(README_HINT);
        return 1;
      }
      log(`changelog 片段检查通过：${fragments.length} 个片段`);
      return 0;
    }
    if (command === 'compose') {
      if (rest.length > 0) throw new UsageError('compose 不接受参数');
      const { fragments, problems } = collectFragments(root);
      if (problems.length > 0) {
        reportProblems(problems, output);
        return 1;
      }
      log(composeReleaseNotes(fragments).trimEnd());
      return 0;
    }
    if (command === 'pr') {
      const { options, rest: extra } = parseOptions(rest, ['base', 'head', 'branch']);
      if (!options.base || extra.length > 0) throw new UsageError(USAGE);
      const head = options.head ?? 'HEAD';
      const result = evaluatePullRequestFragments({
        changedEntries: gitChangedEntries(root, options.base, head),
        branch: options.branch,
      });
      if (result.problems.length > 0) {
        reportProblems(result.problems, output);
        error(README_HINT);
        return 1;
      }
      if (result.missing) {
        error(`这个 PR 没有新增或修改 ${FRAGMENT_DIR}/*.md。用户可见的改动请补一个片段${result.expected ? `，建议文件名 ${result.expected}` : ''}；`
          + '只改 CI、测试、内部重构或文档的 PR 请加 no-changelog 标签。');
        error(README_HINT);
        if (process.env.GITHUB_ACTIONS === 'true') log('::error::缺少 changelog 片段；不需要片段的 PR 请加 no-changelog 标签');
        return 1;
      }
      const { problems } = checkFragmentFiles(root, result.fragments, gitRevisionReader(root, head), { rawPaths: true });
      if (problems.length > 0) {
        reportProblems(problems, output);
        error(README_HINT);
        return 1;
      }
      if (result.nameMismatch) {
        const message = `片段文件名建议与分支一致：${result.expected}`;
        log(process.env.GITHUB_ACTIONS === 'true' ? `::warning::${message}` : `提示：${message}`);
      }
      log(`changelog 片段检查通过：${result.fragments.join('、')}`);
      return 0;
    }
    throw new UsageError(USAGE);
  } catch (cause) {
    error(cause instanceof Error ? cause.message : String(cause));
    return cause instanceof UsageError ? 2 : 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = runCli(process.argv.slice(2));
}
