import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

describe('docker and release workflows', () => {
  it('uses Node 25 and only publishes amd64 and arm64 images', () => {
    const dockerfile = readFileSync(resolve(process.cwd(), 'docker/Dockerfile'), 'utf8');
    const ciWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/ci.yml'), 'utf8');
    const releaseWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/release.yml'), 'utf8');
    const ghcrWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/publish-ghcr.yml'), 'utf8');

    expect(dockerfile).toContain('FROM node:25-bookworm-slim AS builder');
    expect(dockerfile).toContain('FROM node:25-bookworm-slim');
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
    expect(entrypoint).toContain('-xdev');
    expect(entrypoint).toContain('-user 0');
    expect(entrypoint).toContain('-type f -links 1');
    expect(entrypoint).toContain('chown -h --from=0');
    expect(entrypoint).not.toMatch(/chown\s+-\w*R/);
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
  });

  it('smoke-tests each native server bundle before publishing it', () => {
    const releaseWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/release.yml'), 'utf8');
    expect(releaseWorkflow).toMatch(/build-server-bundle:[\s\S]+?container: node:25-bookworm-slim/);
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

// 设置 METAPI_TEST_DOCKER_IMAGE 为本地构建的镜像名后运行，不下载镜像或创建持久卷。
const image = process.env.METAPI_TEST_DOCKER_IMAGE || '';
describe.runIf(image)('Docker upgrade entrypoint', () => {
  function run(options: string[], ...command: string[]) {
    const result = spawnSync('docker', [
      'run', '--rm', '--pull=never', '--name', `metapi-685-test-${process.pid}`,
      '--network', 'none', '--tmpfs', '/app/runtime:mode=755', ...options, image, ...command,
    ], { encoding: 'utf8', timeout: 15_000 });
    if (result.error) throw result.error;
    return result;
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
      '1000', '1000', '1000', '1000', '1000', '1000', '1000', '0', '0', '1234', '0', '0',
    ]);
  });

  it('reports the affected mount and effective user on permission errors', () => {
    const result = run(['--tmpfs', '/app/data:mode=755', '--user', '1234:1234']);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/\/app\/data.*read-write.*1234:1234/);
  });

  it('reports a skipped hard link before the runner can attempt migration', () => {
    const floor = '/app/data/.metapi-database-floor-test.json';
    const result = run(['--tmpfs', '/app/data:mode=755', '--entrypoint', 'sh'], '-ec', `
      touch ${floor}
      ln ${floor} /app/data/shared
      exec docker-entrypoint.sh node /app/docker-runner.mjs
    `);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(`chown -h 1000:1000 ${floor}`);
    expect(result.stderr).not.toContain('[metapi-runner]');
  });

  it('checks nested permissions with the explicit service identity', () => {
    const result = run(['--tmpfs', '/app/data:mode=755', '--entrypoint', 'sh'], '-ec', `
      chown 1234:1234 /app/data /app/runtime
      mkdir -m 700 /app/runtime/.locks-state
      exec setpriv --reuid=1234 --regid=1234 --clear-groups docker-entrypoint.sh node /app/docker-runner.mjs
    `);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('chown -h 1234:1234 /app/runtime/.locks-state');
    expect(result.stderr).not.toContain('[metapi-runner]');
  });

  it('stops before migration and explains how to fix a read-only volume', () => {
    const result = run(['--tmpfs', '/app/data:ro,mode=755']);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/\/app\/data.*read-write.*1000:1000/);
  });
});
