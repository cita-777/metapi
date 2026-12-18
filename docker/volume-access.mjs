// 镜像内与 Runner 共用数据库路径和版本契约。入口通过 stdin 传入配置，不继承 NODE_OPTIONS。
import { spawnSync } from 'node:child_process';
import { accessSync, constants, readFileSync, readlinkSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { databaseDialect, resolveRuntimeSqlitePath } from './database-state.mjs';
import { parseReleaseVersion } from './update-contract.mjs';

const [dataDir, runtimeDir, DB_TYPE, DB_URL] = readFileSync(0, 'utf8').split('\0');
const data = '/app/data';
const runtime = '/app/runtime';
const repair = process.getuid() === 0;
const nestedMounts = readFileSync('/proc/self/mountinfo', 'utf8').trimEnd().split('\n')
  .map(line => line.split(' ')[4].replace(/\\([0-7]{3})/g, (_, octal) => String.fromCharCode(parseInt(octal, 8))));

// GNU find -regex 匹配完整路径。配置中的路径必须按字面匹配。
const literal = path => path.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&');
const temporary = '[.]tmp-[0-9]+-[0-9a-f-]+';

function currentRelease() {
  try {
    const target = readlinkSync(runtime + '/current');
    const version = parseReleaseVersion(target.slice('releases/'.length))?.normalized;
    if (version && target === 'releases/' + version) return literal(runtime + '/' + target);
  } catch (error) {
    if (error.code !== 'ENOENT' && error.code !== 'EINVAL' && error.code !== 'EACCES') throw error;
  }
}

// 每条规则同时描述属主范围和启动权限。省略权限的项只整理，不阻塞启动。
function managedPaths(root) {
  const rules = [];
  const add = (pattern, access, type) => rules.push({ pattern, access, type });
  add(root, 'rw', 'd');
  if (root === data) {
    const locations = new Set([data]);
    if (databaseDialect({ DB_TYPE }) === 'sqlite') {
      const db = resolve(resolveRuntimeSqlitePath(DB_URL, data));
      if (db.startsWith(data + '/')) {
        add(literal(db) + '(-wal|-shm|-journal)?', 'rw', 'f');
        locations.add(dirname(db));
        for (let dir = dirname(db); dir !== data; dir = dirname(dir)) add(literal(dir), 'rw', 'd');
      }
    }
    for (const dir of locations) {
      const floor = literal(dir) + '/[.]metapi-database-floor-[^/]+[.]json';
      add(floor, 'rw', 'f');
      add(floor + temporary, undefined, 'f');
      add(literal(dir) + '/[.]locks-[^/]+(/.*)?', 'rw');
    }
  } else {
    const current = !repair && currentRelease();
    // 首次复制 bootstrap 需要写 releases；复用 current 时只读也能启动。
    const releases = runtime + '/releases';
    add(releases, current ? 'r' : 'rw', 'd');
    if (current) {
      try { accessSync(releases, constants.W_OK); } catch {
        console.warn('[metapi] /app/runtime/releases is not writable; installing new releases requires write access.');
      }
    }
    add(runtime + '/(staging|[.]locks-[^/]+)', 'rw', 'd');
    add(runtime + '/(releases|staging|[.]locks-[^/]+)/.*');
    add(runtime + '/[.]locks-[^/]+/[^/]+[.]json', 'r', 'f');
    const state = runtime + '/(state|pending|database-state)[.]json';
    add(state, 'r', 'f');
    add(state + temporary, undefined, 'f');
    add(runtime + '/[.]update[.]lock(' + temporary + ')?', undefined, 'f');
    add(runtime + '/[.]write-probe-[0-9]+-[0-9a-f]+', undefined, 'f');
    add(runtime + '/(current|previous|[.](current|previous)[.]tmp-[0-9]+(-[0-9a-f]+)?)', undefined, 'l');
    // 历史版本回收是尽力而为，当前版本的载荷只需可读。
    if (current) add(current + '(/.*)?', 'r');
  }
  return rules;
}

function permissionError(path) {
  const owner = process.getuid() + ':' + process.getgid();
  // 保留结尾换行。单引号内只有单引号自身需要单独转义。
  const host = "'" + path.replace(/^\/app\//, './').replaceAll("'", "'\\''") + "'";
  console.error('[metapi] Cannot access %s. Mount it read-write and grant %s access.', JSON.stringify(path), owner);
  console.error('Stop Metapi and back up both volumes. For a root-owned volume, start once with the default user (omit --user / user:) to repair all Metapi files for 1000:1000.');
  console.error('For bind mounts, run on the host from the Compose directory. Adjust the path and check for shared hard links first:');
  console.error('sudo chown -h %s %s && sudo chmod u+rwX %s', owner, host, host);
  process.exit(1);
}

function inspect(root) {
  const args = ['-P', root, '-xdev', '-regextype', 'posix-extended'];
  for (const mount of nestedMounts) {
    if (mount.startsWith(root + '/')) args.push('-regex', literal(mount), '-prune', '-o');
  }
  // 只进入白名单目录。-P 不跟随链接；-xdev 仍会访问挂载点，故另行剪枝。
  const rules = managedPaths(root).filter(rule => repair || rule.access);
  function matches(entries) {
    const predicates = entries.map(({ pattern, type }) =>
      ['-regex', pattern, ...(type ? ['-type', type] : [])]);
    return ['(', ...predicates.flatMap((p, i) => i ? ['-o', ...p] : p), ')'];
  }
  args.push('!', ...matches(rules), '-prune', '-o');
  if (repair) {
    args.push('-user', '0', '(', '-type', 'd', '-o', '-type', 'l', '-o', '-type', 'f', '-links', '1', ')',
      '-execdir', '/usr/bin/chown', '-h', '--from=0', '1000:1000', '--', '{}', '+');
  } else {
    args.push('!', '-type', 'l', '(', '!', '-readable', '-o', '-type', 'd', '!', '-executable',
      '-o', ...matches(rules.filter(rule => rule.access === 'rw')), '!', '-writable', ')',
      '-print0', '-quit');
  }

  const result = spawnSync('/usr/bin/find', args, { env: { PATH: '/usr/bin:/bin' }, encoding: 'utf8' });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    if (repair) throw new Error(result.stderr || 'find exited with ' + (result.signal || result.status));
    process.stderr.write(result.stderr);
    process.exit(1);
  }
  if (result.stdout) permissionError(result.stdout.slice(0, -1));
}

for (const [root, configured] of [[data, dataDir], [runtime, runtimeDir.trim() || runtime]]) {
  if (resolve(configured) !== root) continue;
  try {
    inspect(root);
  } catch (error) {
    if (!repair) throw error;
    console.warn('[metapi] Ownership repair incomplete for %s: %s', root, error.message.split('\n')[0]);
  }
}
