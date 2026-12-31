import { describe, expect, it, onTestFinished } from 'vitest';
import { load } from 'js-yaml';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { RELEASE_NODE_MAJOR } from '../runtime/update-contract.mjs';

describe('docker and release workflows', () => {
  it('keeps both Docker stages, build targets and workflow pins on the release Node major', () => {
    const dockerfile = readFileSync(resolve(process.cwd(), 'docker/Dockerfile'), 'utf8');
    const major = String(RELEASE_NODE_MAJOR);
    const minimum = `${major}.0.0`;
    expect(readFileSync('.nvmrc', 'utf8').trim()).toBe(major);
    expect(JSON.parse(readFileSync('package.json', 'utf8')).engines.node).toBe(`>=${minimum}`);
    const image = `node:${major}-bookworm-slim`;
    expect(dockerfile.match(/^FROM .+$/gm)).toEqual([`FROM ${image} AS builder`, `FROM ${image}`]);
    expect(dockerfile.match(/--target=\S+/g)).toEqual(Array(2).fill(`--target=node${major}`));
    for (const name of ['ci', 'docs-pages', 'harness-drift-report', 'promote-release', 'release', 'translate-docs']) {
      const workflow = readFileSync(`.github/workflows/${name}.yml`, 'utf8');
      const pins = Array.from(workflow.matchAll(/(?:NODE_VERSION|node-version): (\d+)/g), match => match[1]);
      expect([...new Set(pins)], name).toEqual([major]);
    }
  });

  it('only publishes amd64 and arm64 images', () => {
    const ciWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/ci.yml'), 'utf8');
    const releaseWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/release.yml'), 'utf8');
    const ghcrWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/publish-ghcr.yml'), 'utf8');

    for (const workflow of [ciWorkflow, releaseWorkflow, ghcrWorkflow]) {
      expect(workflow).toContain('arch: amd64');
      expect(workflow).toContain('arch: arm64');
      expect(workflow).not.toContain('armv7');
      expect(workflow).not.toContain('linux/arm/v7');
    }
  });

  it('keeps the runtime volume and stable runner in the Compose image', () => {
    const dockerfile = readFileSync(resolve(process.cwd(), 'docker/Dockerfile'), 'utf8');
    const compose = readFileSync(resolve(process.cwd(), 'docker/docker-compose.yml'), 'utf8');
    expect(dockerfile).toContain('ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]');
    expect(dockerfile).toContain('CMD ["node", "/app/docker-runner.mjs"]');
    const entrypoint = readFileSync(resolve(process.cwd(), 'docker/docker-entrypoint.sh'), 'utf8');
    expect(entrypoint).toContain('setpriv --reuid=1000 --regid=1000 --no-new-privs');
    const access = readFileSync(resolve(process.cwd(), 'docker/volume-access.mjs'), 'utf8');
    expect(access).toContain("'-P', root, '-xdev'");
    expect(access).toContain("'-user', '0'");
    expect(access).toContain("'-type', 'f', '-links', '1'");
    expect(access).toContain("'/usr/bin/chown', '-h', '--from=0'");
    expect(access).not.toContain("'-R'");
    expect(dockerfile).toContain('/usr/local/bin/cosign');
    expect(dockerfile).toContain('rm -rf node_modules/@resvg/resvg-js-linux-*-musl');
    expect(dockerfile).toContain('VOLUME ["/app/data", "/app/runtime"]');
    expect(dockerfile).toContain('TARGETARCH="${TARGETARCH}" node scripts/release/release-metadata.mjs');
    expect(dockerfile).toContain('npm rebuild better-sqlite3 --no-audit --no-fund');
    expect(dockerfile).toContain("find node_modules -type f -name 'test_extension.node' -delete");
    expect(dockerfile).toContain('find /tmp/metapi-bootstrap -type l -delete');
    expect(dockerfile).not.toContain('COPY --from=builder /app/node_modules ./node_modules');
    expect(dockerfile).not.toContain('COPY --from=builder /app/package.json ./package.json');
    expect(dockerfile).not.toMatch(/helm|kubectl|deploy-helper/i);
    expect(dockerfile).not.toMatch(/^ENV UPDATE_CENTER_RUNTIME_PERSISTENT=/m);
    expect(dockerfile).not.toContain('/app/runtime/.persistent');
    expect(compose).toContain('./runtime:/app/runtime');
    expect(compose).toContain('UPDATE_CENTER_RUNTIME_PERSISTENT: "true"');
    // 健康检查不经过 ENTRYPOINT，必须显式调用入口脚本才能降权。
    expect(composeHealthcheck().slice(0, 4)).toEqual(['CMD', '/usr/local/bin/docker-entrypoint.sh', 'node', '-e']);
  });

  it('smoke-tests each native server bundle before publishing it', () => {
    const releaseWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/release.yml'), 'utf8');
    expect(releaseWorkflow.split('build-server-bundle:')[1]).toContain(`container: node:${RELEASE_NODE_MAJOR}-bookworm-slim`);
    expect(releaseWorkflow).toContain('Smoke-test server bundle and stable runner');
    expect(releaseWorkflow).toContain('better-sqlite3');
    expect(releaseWorkflow).toContain('docker-runner.mjs');
    expect(releaseWorkflow).toContain('state.schemaVersion !== 1');
    expect(releaseWorkflow).toContain("join(runtime, 'current/dist/web'), version");
    expect(releaseWorkflow).toContain('await validateUpdateCenterBundle');
    expect(releaseWorkflow).toContain('server-assets/checksums.txt');
    expect(releaseWorkflow).toContain('checksums.txt.sigstore.json');
  });

  it('does not install cluster tooling in the server image', () => {
    const dockerfile = readFileSync(resolve(process.cwd(), 'docker/Dockerfile'), 'utf8');
    expect(dockerfile).not.toMatch(/KUBECTL_VERSION|HELM_VERSION|dl\.k8s\.io|get\.helm\.sh/i);
    expect(dockerfile).toContain('npm prune --omit=dev');
  });

  it('derives image names from the configured Docker Hub secret', () => {
    const ciWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/ci.yml'), 'utf8');
    const releaseWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/release.yml'), 'utf8');
    expect(ciWorkflow).toContain('DOCKERHUB_IMAGE: ${{ secrets.DOCKERHUB_USERNAME }}/metapi');
    expect(releaseWorkflow).toContain('DOCKERHUB_IMAGE: ${{ secrets.DOCKERHUB_USERNAME }}/metapi');
  });
});

// 设置 METAPI_TEST_DOCKER_IMAGE 为本地构建的镜像名后运行。仅使用隔离网络和临时卷。
const image = process.env.METAPI_TEST_DOCKER_IMAGE || '';
describe.runIf(image)('Docker upgrade entrypoint', () => {
  const lifecycleTimeout = 90_000;

  // VFS 会在创建时复制整个本地镜像。等容器创建完成再计启动时间，
  // 否则客户端超时后，守护进程可能在清理结束后才把容器注册到卷上。
  function create(name: string, ...args: string[]) {
    execFileSync('docker', ['create', '--pull=never', '--network', 'none', '--name', name, ...args], { timeout: lifecycleTimeout });
  }

  it.each(['default', '1000:1000'])('starts with unrelated volume entries and a read-only dist (%s)', (user) => {
    const name = `metapi-685-r2-test-${randomUUID()}`;
    const volumes = [`${name}-data`, `${name}-runtime`];
    const mounts = ['-v', `${volumes[0]}:/app/data`, '-v', `${volumes[1]}:/app/runtime`];
    const docker = (...args: string[]) => execFileSync('docker', args, { encoding: 'utf8', timeout: 35_000 });
    const ready = () => {
      const probe = `
        for i in {1..100}; do
          if { exec 3<>/dev/tcp/127.0.0.1/4000; } 2>/dev/null; then
            printf 'GET /healthz HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n' >&3
            cat <&3
            exit
          fi
          sleep 0.2
        done
        exit 1
      `;
      const response = docker('exec', name, 'bash', '-ec', probe);
      expect(response).toMatch(/^HTTP\/1\.1 200/);
      expect(response).toContain('"ready":true');
    };
    // 单独清理，卷清理错误不会盖住最先失败的命令。
    onTestFinished(() => {
      spawnSync('docker', ['rm', '-f', name, `${name}-setup`], { timeout: 35_000 });
      docker('volume', 'rm', '--force', ...volumes);
    });

    create(`${name}-setup`, '--rm', ...mounts, '--entrypoint', 'sh', image, '-ec', `
      mkdir -m 700 /app/data/lost+found /app/runtime/lost+found
      mkdir /app/runtime/@eaDir
      chown 1026:100 /app/runtime/@eaDir
      mkdir -m 700 /app/runtime/staging /app/runtime/releases
      chown 1000:1000 /app/runtime/staging /app/runtime/releases
      mkdir -m 700 /app/runtime/staging/stale /app/runtime/releases/1.3.9
    `);
    docker('start', '-a', `${name}-setup`);
    create(name, ...mounts, ...(user === 'default' ? [] : ['--user', user]),
      '-e', 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:.', image);
    docker('start', name);
    ready();
    // docker exec 与健康检查一样以容器用户运行、不经过 ENTRYPOINT，用它复现 Compose 健康检查。
    const [, entry, ...probe] = composeHealthcheck();
    docker('exec', name, entry, ...probe);
    expect(docker('exec', name, entry, 'node', '-e', 'process.stdout.write(process.getuid() + ":" + process.getgid())')).toBe('1000:1000');
    docker('exec', '-u', '1000:1000', name, 'chmod', '555', '/app/runtime/releases', '/app/runtime/current/dist');
    docker('restart', name);
    ready();
    expect(docker('exec', name, 'stat', '-c', '%u:%g %a',
      '/app/data/lost+found', '/app/runtime/lost+found', '/app/runtime/@eaDir',
      '/app/runtime/current/dist').trim().split('\n')).toEqual(['0:0 700', '0:0 700', '1026:100 755', '1000:1000 555']);
  }, lifecycleTimeout);

  function run(options: string[], ...command: string[]) {
    const name = `metapi-685-r2-test-${randomUUID()}`;
    try {
      create(name, '--rm', '--tmpfs', '/app/runtime:mode=755', ...options, image, ...command);
      const result = spawnSync('docker', ['start', '-a', name], { encoding: 'utf8', timeout: 15_000 });
      if (result.error) throw result.error;
      return result;
    } finally {
      // 客户端中断或启动失败时，容器可能尚未进入 --rm 生效的运行阶段。
      spawnSync('docker', ['rm', '-f', '-v', name], { timeout: 15_000 });
    }
  }

  it('honors the runner startup block even with a root-owned database and 1.3.x Cmd', () => {
    const result = run(['--tmpfs', '/app/data:mode=755', '--entrypoint', 'sh'], '-ec', `
      touch /app/data/hub.db /app/data/hub.db-wal
      echo '{"startupBlocked":true}' > /app/runtime/state.json
      exec docker-entrypoint.sh sh -c 'node dist/server/db/migrate.js && node dist/server/index.js'
    `);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('[metapi-runner] update transaction exhausted');
  });

  it('drops root for custom commands and honors an explicit non-root user', () => {
    const options = ['--tmpfs', '/app/data'];
    expect(run(options, 'sh', '-c', 'id -u').stdout.trim()).toBe('1000');
    expect(run([...options, '--user', '1234:1234'], 'id', '-u').stdout.trim()).toBe('1234');
  });

  it('restores a writable service home without overriding an explicit HOME', () => {
    const options = ['--tmpfs', '/app/data'];
    for (const env of [[], ['-e', 'HOME=']]) {
      const result = run([...options, ...env], 'sh', '-ec', 'mkdir "$HOME/.sigstore" && printenv HOME');
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout.trim()).toBe('/home/node');
    }
    expect(run([...options, '-e', 'HOME=/custom'], 'printenv', 'HOME').stdout.trim()).toBe('/custom');
  });

  it('preserves supplementary groups except root when dropping privileges', () => {
    const result = run(['--tmpfs', '/app/data', '--group-add', '2000', '--group-add', '3000'], 'id', '-G');
    expect(result.stdout.trim().split(/\s+/).sort()).toEqual(['1000', '2000', '3000']);
  });

  it('repairs a 1.4 root run without taking over shared files or traversing mounts and links', () => {
    const result = run([
      '--tmpfs', '/app/data:mode=755', '--tmpfs', '/app/data/nested:mode=755',
      '-e', 'DATA_DIR=./data', '-e', 'UPDATE_CENTER_RUNTIME_DIR=/app/runtime/', '--entrypoint', 'sh',
    ], '-ec', `
      mkdir -m 700 /app/data/.locks-database-floor /app/runtime/.locks-state
      mkdir -p /app/runtime/releases/1.4.0/dist
      touch /app/data/.metapi-database-floor-test.json /app/runtime/releases/1.4.0/dist/server.js
      echo '{"startupBlocked":true}' > /app/runtime/state.json
      chmod 600 /app/data/.metapi-database-floor-test.json /app/runtime/state.json
      ln -s releases/1.4.0 /app/runtime/current
      touch /tmp/outside /app/data/shared /app/data/other /app/data/nested/file
      ln -s /tmp/outside /app/data/link
      ln /app/data/shared /app/data/second
      chown 1234:1234 /app/data/other
      docker-entrypoint.sh node /app/docker-runner.mjs || test "$?" = 1
      stat -c %u /app/data/.metapi-database-floor-test.json /app/data/.locks-database-floor \
        /app/runtime/.locks-state /app/runtime/state.json /app/runtime/releases/1.4.0/dist/server.js \
        /app/runtime/current /app/data/link /tmp/outside /app/data/shared /app/data/other \
        /app/data/nested /app/data/nested/file
    `);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).toContain('[metapi-runner] update transaction exhausted');
    expect(result.stdout.trim().split(/\s+/)).toEqual([
      '1000', '1000', '1000', '1000', '1000', '1000', '0', '0', '0', '1234', '0', '0',
    ]);
  });

  it('reports the affected mount and effective user on permission errors', () => {
    const result = run(['--tmpfs', '/app/data:mode=755', '--user', '1234:1234']);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/\/app\/data.*read-write.*1234:1234/);
  });

  it('repairs the selected SQLite path and its floor without taking sibling files', () => {
    const result = run(['--tmpfs', '/app/data', '--entrypoint', 'sh',
      '-e', 'DB_TYPE=sqlite', '-e', 'DB_URL=file:///app/data/org%2Fdb%5B1%5D.sqlite'], '-ec', `
      mkdir -m 700 /app/data/org
      touch /app/data/org/db[1].sqlite /app/data/org/db[1].sqlite-wal /app/data/org/.metapi-database-floor-test.json
      touch /app/data/org/db1.sqlite /app/data/hub.db
      echo '{"startupBlocked":true}' > /app/runtime/state.json
      docker-entrypoint.sh node /app/docker-runner.mjs || test "$?" = 1
      stat -c %u /app/data/org '/app/data/org/db[1].sqlite' '/app/data/org/db[1].sqlite-wal' \
        /app/data/org/.metapi-database-floor-test.json /app/data/org/db1.sqlite /app/data/hub.db
    `);
    expect(result.stderr).toContain('update transaction exhausted');
    expect(result.stdout.trim().split(/\s+/)).toEqual(['1000', '1000', '1000', '1000', '0', '0']);
  });

  it('explains both volume-wide recovery and the exact bind path for a private database', () => {
    const result = run(['--tmpfs', '/app/data:uid=1000', '--entrypoint', 'sh'], '-ec', `
      touch /app/data/hub.db
      chmod 600 /app/data/hub.db
      exec setpriv --reuid=1000 --regid=1000 --clear-groups docker-entrypoint.sh node /app/docker-runner.mjs
    `);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('/app/data/hub.db');
    expect(result.stderr).toContain('omit --user');
    expect(result.stderr).toContain("sudo chown -h 1000:1000 './data/hub.db'");
  });

  it('preserves quotes and trailing newlines in the suggested POSIX shell command', () => {
    const leaf = ".locks-中文'\n";
    const result = run(['--tmpfs', '/app/data:uid=1000', '--entrypoint', 'sh'], '-ec', `
      mkdir -m 700 "/app/data/${leaf}"
      exec setpriv --reuid=1000 --regid=1000 --clear-groups docker-entrypoint.sh node /app/docker-runner.mjs
    `);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(JSON.stringify('/app/data/' + leaf));
    const command = result.stderr.slice(result.stderr.indexOf('sudo chown'));
    for (const shell of ['dash', 'bash']) {
      const parsed = run(['--tmpfs', '/app/data'], shell, '-ec', `sudo() { printf '%s\\0' "$@"; }\n${command}`);
      expect(parsed.status, parsed.stderr).toBe(0);
      expect(parsed.stdout.split('\0')).toEqual([
        'chown', '-h', '1000:1000', './data/' + leaf, 'chmod', 'u+rwX', './data/' + leaf, '',
      ]);
    }
  });

  it('reports a skipped hard link before the runner can attempt migration', () => {
    const floor = '/app/data/.metapi-database-floor-test.json';
    const result = run(['--tmpfs', '/app/data:mode=755', '--entrypoint', 'sh'], '-ec', `
      touch ${floor}
      ln ${floor} /app/data/shared
      exec docker-entrypoint.sh node /app/docker-runner.mjs
    `);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(`chown -h 1000:1000 './data/.metapi-database-floor-test.json'`);
    expect(result.stderr).not.toContain('[metapi-runner]');
  });

  it('checks nested permissions with the explicit service identity', () => {
    const result = run(['--tmpfs', '/app/data:mode=755', '--entrypoint', 'sh'], '-ec', `
      chown 1234:1234 /app/data /app/runtime
      mkdir -m 700 /app/runtime/.locks-state
      exec setpriv --reuid=1234 --regid=1234 --clear-groups docker-entrypoint.sh node /app/docker-runner.mjs
    `);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("chown -h 1234:1234 './runtime/.locks-state'");
    expect(result.stderr).not.toContain('[metapi-runner]');
  });

  it('stops before migration and explains how to fix a read-only volume', () => {
    const result = run(['--tmpfs', '/app/data:ro,mode=755']);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/\/app\/data.*read-write.*1000:1000/);
  });
});

function composeHealthcheck() {
  const compose = load(readFileSync(resolve(process.cwd(), 'docker/docker-compose.yml'), 'utf8')) as {
    services: { metapi: { healthcheck: { test: string[] } } };
  };
  return compose.services.metapi.healthcheck.test;
}
