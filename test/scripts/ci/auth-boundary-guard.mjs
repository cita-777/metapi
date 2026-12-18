// 每个变动的鉴权边界都需要本次变更新增的「路径 理由」条目。
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

export const BOUNDARY_FILES = [
  { id: 'apiPath', path: 'src/server/middleware/apiPath.ts', pick: 'file' },
  { id: 'auth', path: 'src/server/middleware/auth.ts', pick: 'file' },
  { id: 'isPublicApiRoute', path: 'src/server/desktop.ts', pick: 'public-route' },
  { id: 'trustProxy', path: 'src/server/config.ts', pick: 'trust-proxy' },
];

export const ALLOW_FILE = 'test/ci/auth-boundary-allow.txt';

export function normalizeText(text) {
  return String(text ?? '').replaceAll('\r\n', '\n');
}

export function extractIsPublicApiRoute(source) {
  const text = normalizeText(source);
  const file = ts.createSourceFile('desktop.ts', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  if (file.parseDiagnostics.length) return null;
  const declaration = file.statements.find((node) => ts.isFunctionDeclaration(node)
    && node.name?.text === 'isPublicApiRoute' && node.body
    && node.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword));
  return declaration ? text.slice(declaration.getStart(file), declaration.end) : null;
}

export function extractTrustProxyPortion(source) {
  const lines = normalizeText(source).split('\n').filter((line) => (
    /trustedProxies:\s*parseCsvList\(env\.TRUSTED_PROXIES\)/.test(line)
    || /trustProxy:\s*appConfig\.trustedProxies\.length > 0 \? appConfig\.trustedProxies : false/.test(line)
  ));
  return lines.length > 0 ? lines.join('\n') : null;
}

export function selectPortion(source, pick) {
  if (pick === 'public-route') return extractIsPublicApiRoute(source);
  if (pick === 'trust-proxy') return extractTrustProxyPortion(source);
  return normalizeText(source);
}

function readAllowEntries(text) {
  return normalizeText(text)
    .split('\n')
    .map((line) => line.trim().replace(/\s+/g, ' '))
    .filter((line) => line && !line.startsWith('#'));
}

export function compareBoundary(baseFiles, headFiles) {
  return BOUNDARY_FILES.map((file) => {
    const base = selectPortion(baseFiles[file.path], file.pick);
    const head = selectPortion(headFiles[file.path], file.pick);
    return {
      id: file.id,
      path: file.path,
      changed: base === null || head === null || base !== head,
      missing: base === null || head === null,
    };
  }).filter((item) => item.changed);
}

export function decideAuthBoundary(changes, headText, baseText) {
  if (changes.length === 0) return { ok: true, allowed: false, changes };
  const inherited = new Set(readAllowEntries(baseText));
  const entries = readAllowEntries(headText).filter((entry) => !inherited.has(entry));
  const uncovered = changes.filter(({ path }) => !entries.some((entry) => entry.startsWith(path + ' ')));
  if (uncovered.length) return { ok: false, allowed: false, changes, uncovered };
  return { ok: true, allowed: true, changes };
}

function readTreeFile(root, file) {
  const fullPath = resolve(root, file);
  if (!existsSync(fullPath)) return null;
  return readFileSync(fullPath, 'utf8');
}

function gitShow(base, file, root) {
  const listed = execFileSync('git', ['ls-tree', '--name-only', base, '--', file], {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (!listed.trim()) return null;
  return execFileSync('git', ['show', `${base}:${file}`], {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function assertGitBaseExists(base, root) {
  try {
    execFileSync('git', ['rev-parse', '--verify', '--quiet', `${base}^{commit}`], {
      cwd: root,
      stdio: 'ignore',
    });
  } catch {
    throw new Error(`Cannot resolve git base "${base}" in ${root}`);
  }
}

function loadPair(options) {
  if (!options.baseRoot) {
    assertGitBaseExists(options.base, options.root);
  }
  const baseFiles = {};
  const headFiles = {};
  for (const path of [...BOUNDARY_FILES.map((file) => file.path), ALLOW_FILE]) {
    baseFiles[path] = options.baseRoot
      ? readTreeFile(options.baseRoot, path)
      : gitShow(options.base, path, options.root);
    headFiles[path] = readTreeFile(options.headRoot || options.root, path);
  }
  return { baseFiles, headFiles };
}

export function evaluateAuthBoundary(options) {
  const root = resolve(options.root || process.cwd());
  const { baseFiles, headFiles } = loadPair({ ...options, root });
  const changes = compareBoundary(baseFiles, headFiles);
  const allowPath = resolve(options.headRoot || root, ALLOW_FILE);
  const decision = decideAuthBoundary(changes, headFiles[ALLOW_FILE], baseFiles[ALLOW_FILE]);
  return { ...decision, allowPath };
}

function printDecision(decision, baseLabel) {
  if (decision.changes.length === 0) {
    console.log(`auth boundary: matches ${baseLabel}`);
    return;
  }
  console.log(`auth boundary: differs from ${baseLabel}`);
  for (const change of decision.uncovered ?? decision.changes) {
    console.log(`- ${change.path}${change.missing ? ' (missing portion)' : ''}`);
  }
  if (decision.allowed) {
    console.log('allowed: each changed boundary has a new reason');
    return;
  }
  console.log(`Add a new "<path> <reason>" line in ${ALLOW_FILE} for each uncovered path above. Entries from the base do not count.`);
}

function parseArgs(argv) {
  const options = { root: process.cwd(), base: 'origin/main' };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--base') options.base = argv[++index];
    else if (arg === '--root') options.root = resolve(argv[++index]);
    else if (arg === '--base-root') options.baseRoot = resolve(argv[++index]);
    else if (arg === '--head-root') options.headRoot = resolve(argv[++index]);
    else throw new Error(`unknown argument: ${arg}`);
  }
  return options;
}

const isMain = process.argv[1]
  && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1]);

if (isMain) {
  try {
    const options = parseArgs(process.argv.slice(2));
    const decision = evaluateAuthBoundary(options);
    printDecision(decision, options.baseRoot || options.base);
    process.exitCode = decision.ok ? 0 : 1;
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
