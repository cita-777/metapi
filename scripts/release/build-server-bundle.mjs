import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import * as tar from 'tar';
import { parseReleaseVersion, RELEASE_NODE_MAJOR } from '../runtime/update-contract.mjs';
import { releaseMetadata } from './release-metadata.mjs';
import { assertBuiltWebVersion, resolveWebRelease } from './web-release.mjs';

const SCRIPT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const MAX_ARCHIVE_PATH_LENGTH = 4_096;

function parseArgs(argv) {
  const options = { version: undefined, arch: '', outDir: resolve(SCRIPT_ROOT, 'release-server'), allowCrossArch: false };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--version') options.version = String(argv[++index] || '');
    else if (arg === '--arch') options.arch = String(argv[++index] || '');
    else if (arg === '--out-dir') options.outDir = resolve(String(argv[++index] || options.outDir));
    else if (arg === '--allow-cross-arch') options.allowCrossArch = true;
    else if (arg === '--help' || arg === '-h') {
      console.log('Usage: node scripts/release/build-server-bundle.mjs [--version 2.0.0] [--arch amd64|arm64] [--out-dir path] [--allow-cross-arch]');
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return options;
}

function assertNativeBuildTarget(arch, allowCrossArch, platform = process.platform) {
  const explicitlyAllowed = allowCrossArch || ['1', 'true', 'yes', 'on'].includes(String(process.env.METAPI_ALLOW_CROSS_ARCH_BUILD || '').trim().toLowerCase());
  if (explicitlyAllowed) return;
  if (platform !== 'linux') {
    throw new Error('server release bundles must be built on Linux; pass --allow-cross-arch only for inspection builds');
  }
  const hostArch = normalizeArch(process.arch);
  if (hostArch !== arch) {
    throw new Error(`server release bundle target ${arch} does not match native host architecture ${hostArch}`);
  }
}

function normalizeVersion(input) {
  const parsed = parseReleaseVersion(input);
  if (!parsed) throw new Error(`Invalid release version: ${input}`);
  return resolveWebRelease(parsed.normalized).normalized;
}

function normalizeArch(input) {
  const value = String(input || '').trim().toLowerCase();
  if (value === 'x64' || value === 'x86_64' || value === 'amd64') return 'amd64';
  if (value === 'arm64' || value === 'aarch64') return 'arm64';
  throw new Error(`Unsupported server bundle architecture: ${input || process.arch}`);
}

function ensureFile(path, label) {
  if (!existsSync(path) || !lstatSync(path).isFile()) throw new Error(`${label} is missing: ${path}`);
}

function copyIfPresent(source, target) {
  if (!existsSync(source)) return;
  cpSync(source, target, { recursive: true, force: true });
}

function removeSymlinks(root) {
  if (!existsSync(root)) return;
  for (const entry of readdirSync(root)) {
    const fullPath = join(root, entry);
    const stat = lstatSync(fullPath);
    if (stat.isSymbolicLink()) {
      rmSync(fullPath, { force: true, recursive: true });
      continue;
    }
    if (stat.isDirectory()) removeSymlinks(fullPath);
  }
}

export function stageServerDependencies(source, target) {
  // 工作树的 node_modules 可能指向共享目录。只解析顶层链接，避免清理和裁剪写回源目录。
  cpSync(realpathSync(source), target, { recursive: true });
  // npm 的 .bin 等便捷链接仅供开发使用，更新器要求整个安装包不含符号链接。
  removeSymlinks(target);
}

function removeNativeTestArtifacts(root) {
  if (!existsSync(root)) return;
  for (const path of collectFiles(root)) {
    if (path.endsWith('/test_extension.node') || path.endsWith('\\test_extension.node')) {
      rmSync(path, { force: true });
    }
  }
}

// 开发者可能刚在同一工作树构建过演示版或桌面端。服务器包只收录两个运行目录。
export function stageServerDist(source, target) {
  for (const name of ['server', 'web']) {
    cpSync(join(source, name), join(target, name), { recursive: true });
  }
  removeSymlinks(target);
  if (existsSync(join(target, 'web', 'mockServiceWorker.js'))) {
    throw new Error('Demo frontend found in server bundle. Run npm run build:web.');
  }
  for (const path of collectFiles(target)) {
    if (path.endsWith('.d.ts')) rmSync(path, { force: true });
  }
}

function collectFiles(root, current = root, result = []) {
  for (const entry of readdirSync(current).sort((left, right) => left < right ? -1 : left > right ? 1 : 0)) {
    const fullPath = join(current, entry);
    const stat = lstatSync(fullPath);
    if (stat.isSymbolicLink()) throw new Error(`Symlinks are not allowed in release staging: ${relative(root, fullPath)}`);
    if (stat.isDirectory()) collectFiles(root, fullPath, result);
    else result.push(fullPath);
  }
  return result;
}

function hashPayload(root) {
  const hash = createHash('sha256');
  for (const path of collectFiles(root).filter((item) => relative(root, item) !== 'release.json')) {
    const relativePath = relative(root, path).replaceAll('\\', '/');
    if (relativePath.length > MAX_ARCHIVE_PATH_LENGTH) throw new Error(`Release path is too long: ${relativePath}`);
    hash.update(relativePath);
    hash.update('\0');
    hash.update(readFileSync(path));
    hash.update('\0');
  }
  return hash.digest('hex');
}

async function bundleServerEntries(staging) {
  const entryPoints = [
    ['dist/server/index.js', 'dist/server/index.js'],
    ['dist/server/db/migrate.js', 'dist/server/db/migrate.js'],
  ];
  for (const [input, output] of entryPoints) {
    const source = resolve(SCRIPT_ROOT, input);
    const destination = join(staging, output);
    ensureFile(source, `compiled server entrypoint ${input}`);
    await build({
      entryPoints: [source],
      outfile: destination,
      bundle: true,
      platform: 'node',
      format: 'esm',
      target: `node${RELEASE_NODE_MAJOR}`,
      packages: 'external',
      sourcemap: false,
      legalComments: 'none',
      metafile: false,
    });
  }
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  const packageContents = readFileSync(resolve(SCRIPT_ROOT, 'package.json'), 'utf8');
  const { normalized: version } = resolveWebRelease(JSON.parse(packageContents).version);
  if (options.version !== undefined && normalizeVersion(options.version) !== version) {
    throw new Error(`--version ${options.version} does not match package.json version ${version}`);
  }
  const arch = normalizeArch(options.arch || process.arch);
  assertNativeBuildTarget(arch, options.allowCrossArch);
  const artifactName = `metapi-server-v${version}-linux-${arch}.tar.gz`;
  const outDir = options.outDir;
  mkdirSync(outDir, { recursive: true });
  const staging = join(outDir, `.staging-${version}-${arch}-${process.pid}`);
  rmSync(staging, { recursive: true, force: true });
  mkdirSync(staging, { recursive: true });

  try {
    stageServerDist(resolve(SCRIPT_ROOT, 'dist'), join(staging, 'dist'));
    mkdirSync(join(staging, 'scripts/runtime'), { recursive: true });
    for (const file of readdirSync(resolve(SCRIPT_ROOT, 'scripts/runtime')).filter((name) => name.endsWith('.mjs'))) {
      copyIfPresent(resolve(SCRIPT_ROOT, 'scripts/runtime', file), join(staging, 'scripts/runtime', file));
    }
    assertBuiltWebVersion(readFileSync(join(staging, 'dist/web/index.html'), 'utf8'), version);
    copyIfPresent(resolve(SCRIPT_ROOT, 'drizzle'), join(staging, 'drizzle'));
    stageServerDependencies(resolve(SCRIPT_ROOT, 'node_modules'), join(staging, 'node_modules'));
    writeFileSync(join(staging, 'package.json'), packageContents);
    copyIfPresent(resolve(SCRIPT_ROOT, 'package-lock.json'), join(staging, 'package-lock.json'));
    await bundleServerEntries(staging);
    if (existsSync(join(staging, 'package-lock.json'))) {
      execFileSync(process.env.npm_execpath || 'npm', ['prune', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund', '--prefix', staging], {
        cwd: SCRIPT_ROOT,
        stdio: 'ignore',
        env: process.env,
      });
      execFileSync(process.env.npm_execpath || 'npm', ['rebuild', 'better-sqlite3', '--no-audit', '--no-fund', '--prefix', staging], {
        cwd: SCRIPT_ROOT,
        stdio: 'ignore',
        env: process.env,
      });
      removeSymlinks(join(staging, 'node_modules'));
      removeNativeTestArtifacts(join(staging, 'node_modules'));
    }

    // The supported server images use glibc. npm also installs the optional
    // resvg musl addon because that package does not declare a libc constraint.
    const nodeArch = arch === 'amd64' ? 'x64' : 'arm64';
    rmSync(join(staging, 'node_modules/@resvg', `resvg-js-linux-${nodeArch}-musl`), {
      recursive: true,
      force: true,
    });

    const manifest = releaseMetadata({
      root: SCRIPT_ROOT,
      version,
      arch,
      artifactName,
      artifactSha256: hashPayload(staging),
    });
    writeFileSync(join(staging, 'release.json'), `${JSON.stringify(manifest, null, 2)}\n`);

    const archivePath = join(outDir, artifactName);
    rmSync(archivePath, { force: true });
    await tar.c({ cwd: staging, file: archivePath, gzip: true, portable: true }, ['.']);
    const archiveHash = createHash('sha256').update(readFileSync(archivePath)).digest('hex');
    writeFileSync(join(outDir, `${artifactName}.sha256`), `${archiveHash}  ${artifactName}\n`);
    writeFileSync(join(outDir, 'checksums.txt'), `${archiveHash}  ${artifactName}\n`);
    console.log(JSON.stringify({ artifact: archivePath, checksum: archiveHash, manifest }, null, 2));
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  main().catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}

export {
  assertNativeBuildTarget,
  hashPayload,
  normalizeArch,
  normalizeVersion,
  parseArgs,
};
