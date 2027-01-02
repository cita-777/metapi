import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { copyFileSync, cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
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
  const options = { version: undefined, arch: '', outDir: resolve(SCRIPT_ROOT, 'release-server'), allowCrossArch: false, bootstrap: false };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--version') options.version = String(argv[++index] || '');
    else if (arg === '--arch') options.arch = String(argv[++index] || '');
    else if (arg === '--out-dir') options.outDir = resolve(String(argv[++index] || options.outDir));
    else if (arg === '--bootstrap') options.bootstrap = true;
    else if (arg === '--allow-cross-arch') options.allowCrossArch = true;
    else if (arg === '--help' || arg === '-h') {
      console.log('Usage: node scripts/release/build-server-bundle.mjs [--version 2.0.0] [--arch amd64|arm64] [--out-dir path] [--bootstrap] [--allow-cross-arch]');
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

// 只整理新装的运行依赖。开发工作树可能通过链接共用 node_modules，不能在原地裁剪。
export function cleanServerDependencies(root, arch) {
  // 两种 Linux 发行包均使用 glibc。resvg 的可选依赖没有声明 libc 条件。
  const nodeArch = arch === 'amd64' ? 'x64' : 'arm64';
  const musl = join(root, '@resvg', `resvg-js-linux-${nodeArch}-musl`);
  function clean(dir) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isSymbolicLink() || (entry.isFile() && entry.name === 'test_extension.node')) rmSync(path);
      else if (path === musl) rmSync(path, { recursive: true });
      else if (entry.isDirectory()) clean(path);
    }
  }
  clean(root);
}

function installServerDependencies(staging, arch) {
  // 编译工具来自构建目录。安装包只按锁文件装生产依赖，并在目标架构上构建 SQLite。
  const npm = (...args) => execFileSync('npm', [...args, '--no-audit', '--no-fund'], {
    cwd: staging, stdio: ['ignore', 'ignore', 'inherit'],
  });
  npm('ci', '--omit=dev', '--ignore-scripts', '--prefer-offline');
  npm('rebuild', 'better-sqlite3');
  cleanServerDependencies(join(staging, 'node_modules'), arch);
}

// 开发者可能刚在同一工作树构建过演示版或桌面端。服务器包只收录两个运行目录。
export function stageServerDist(source, target) {
  for (const name of ['server', 'web']) {
    cpSync(join(source, name), join(target, name), {
      recursive: true, filter: path => !path.endsWith('.d.ts') && !lstatSync(path).isSymbolicLink(),
    });
  }
  if (existsSync(join(target, 'web', 'mockServiceWorker.js'))) {
    throw new Error('Demo frontend found in server bundle. Run npm run build:web.');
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
  for (const entry of ['dist/server/index.js', 'dist/server/db/migrate.js']) {
    const source = resolve(SCRIPT_ROOT, entry);
    const destination = join(staging, entry);
    ensureFile(source, `compiled server entrypoint ${entry}`);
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
  const temp = mkdtempSync(join(outDir, '.staging-'));
  const staging = join(temp, 'bundle');

  try {
    // mkdtemp 的目录权限为 0700，归档根目录应沿用普通目录权限。
    mkdirSync(staging);
    stageServerDist(resolve(SCRIPT_ROOT, 'dist'), join(staging, 'dist'));
    assertBuiltWebVersion(readFileSync(join(staging, 'dist/web/index.html'), 'utf8'), version);
    await bundleServerEntries(staging);
    const runtime = resolve(SCRIPT_ROOT, 'scripts/runtime');
    mkdirSync(join(staging, 'scripts/runtime'), { recursive: true });
    for (const entry of readdirSync(runtime, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith('.mjs')) {
        copyFileSync(join(runtime, entry.name), join(staging, 'scripts/runtime', entry.name));
      }
    }
    cpSync(resolve(SCRIPT_ROOT, 'drizzle'), join(staging, 'drizzle'), {
      recursive: true,
      filter(path) {
        if (lstatSync(path).isSymbolicLink()) throw new Error(`Unexpected migration symlink: ${path}`);
        return true;
      },
    });
    writeFileSync(join(staging, 'package.json'), packageContents);
    cpSync(resolve(SCRIPT_ROOT, 'package-lock.json'), join(staging, 'package-lock.json'));
    installServerDependencies(staging, arch);

    // Docker 的内置版本没有下载资产。保持其原有清单，只有可下载归档带载荷摘要。
    const manifest = releaseMetadata({
      root: SCRIPT_ROOT, version, arch,
      ...(options.bootstrap ? {} : { artifactName, artifactSha256: hashPayload(staging) }),
    });
    writeFileSync(join(staging, 'release.json'), `${JSON.stringify(manifest, null, 2)}\n`);
    if (options.bootstrap) {
      rmSync(join(staging, 'package-lock.json'));
      renameSync(staging, join(outDir, 'bootstrap'));
      return;
    }

    const archivePath = join(outDir, artifactName);
    rmSync(archivePath, { force: true });
    await tar.c({ cwd: staging, file: archivePath, gzip: true, portable: true }, ['.']);
    const archiveHash = createHash('sha256').update(readFileSync(archivePath)).digest('hex');
    writeFileSync(join(outDir, `${artifactName}.sha256`), `${archiveHash}  ${artifactName}\n`);
    writeFileSync(join(outDir, 'checksums.txt'), `${archiveHash}  ${artifactName}\n`);
    console.log(JSON.stringify({ artifact: archivePath, checksum: archiveHash, manifest }, null, 2));
  } finally {
    rmSync(temp, { recursive: true, force: true });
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
