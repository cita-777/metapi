import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempDisposableSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { describe, expect, it } from 'vitest';
import { smokePackagedBackend } from './smokePackagedBackend.mjs';

describe('桌面打包', () => {
  it.each([
    ['package:desktop', ['--mac', '--arm64'], ['--mac', '--arm64'], true],
    ['package:desktop:mac:intel', [], ['--mac', '--x64'], true],
    ['package:desktop:prebuilt', ['--linux'], ['--linux'], false],
  ] as const)('%s 只在需要时构建，原样传递目标且不发布', (script, flags, target, rebuild) => {
    using dir = mkdtempDisposableSync(resolve(tmpdir(), 'metapi-pack-'));
    const { scripts } = JSON.parse(readFileSync('package.json', 'utf8'));
    scripts.build = 'node record.cjs build';
    writeFileSync(resolve(dir.path, 'package.json'), JSON.stringify({ scripts }));
    writeFileSync(resolve(dir.path, 'record.cjs'), `
      require('node:fs').appendFileSync('calls', JSON.stringify(process.argv.slice(2)) + '\\n');
    `);
    const bin = resolve(dir.path, 'node_modules/.bin');
    mkdirSync(bin, { recursive: true });
    if (process.platform === 'win32') {
      writeFileSync(resolve(bin, 'electron-builder.cmd'), '@node record.cjs package %*\r\n');
    } else {
      writeFileSync(resolve(bin, 'electron-builder'), '#!/bin/sh\nexec node record.cjs package "$@"\n', { mode: 0o755 });
    }

    execFileSync(process.execPath, ['--run', script, '--', ...flags, '--dir'], { cwd: dir.path, stdio: 'pipe' });
    const calls = readFileSync(resolve(dir.path, 'calls'), 'utf8').trim().split('\n').map(line => JSON.parse(line));
    if (rebuild) expect(calls.shift()).toEqual(['build']);
    expect(calls).toHaveLength(1);
    const [operation, ...args] = calls[0];
    expect(operation).toBe('package');
    expect(args).toEqual(expect.arrayContaining([...target, '--dir']));
    const { values } = parseArgs({
      args, strict: false, options: { publish: { type: 'string' }, config: { type: 'string' } },
    });
    expect(values).toMatchObject({ publish: 'never', config: 'electron-builder.yml' });
  });

  it.each(['web-demo/index.html', 'web/mockServiceWorker.js'])('拒绝混入演示文件的桌面包 %s', async (asset) => {
    using resources = mkdtempDisposableSync(resolve(tmpdir(), 'metapi-desktop-demo-'));
    const dist = resolve(resources.path, 'app/dist');
    mkdirSync(resolve(dist, 'server'), { recursive: true });
    writeFileSync(resolve(dist, 'server/index.js'), '');
    mkdirSync(resolve(dist, asset, '..'), { recursive: true });
    writeFileSync(resolve(dist, asset), '');
    await expect(smokePackagedBackend({ resources: resources.path, executable: process.execPath })).rejects.toThrow(/Demo frontend/);
  });
});
