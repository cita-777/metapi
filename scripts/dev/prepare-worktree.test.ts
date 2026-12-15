import {
  existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { copyIncludedFile, dependencyFingerprint, includeParts, parseIncludes } from './prepare-worktree.mjs';

it('指纹只在锁文件内容、Node 主版本、平台和架构相同时复用', () => {
  const lock = Buffer.from('{"version":1}');
  const fingerprint = dependencyFingerprint(lock, 25, 'linux', 'arm64');
  expect(dependencyFingerprint(Buffer.from(lock), 25, 'linux', 'arm64')).toBe(fingerprint);
  expect(dependencyFingerprint('{}', 25, 'linux', 'arm64')).not.toBe(fingerprint);
  expect(dependencyFingerprint(lock, 26, 'linux', 'arm64')).not.toBe(fingerprint);
  expect(dependencyFingerprint(lock, 25, 'win32', 'arm64')).not.toBe(fingerprint);
  expect(dependencyFingerprint(lock, 25, 'linux', 'x64')).not.toBe(fingerprint);
});

it('忽略注释、空行和 CRLF，保留文件名中的空格', () => {
  expect(parseIncludes(' # 注释\r\n.env \r\n\n  local/config file\n')).toEqual(['.env', 'local/config file']);
});

it.each(['/etc/file', '../file', 'sub/../file', '..\\file', 'C:\\file', 'D:file', '\\\\host\\share', 'sub/.. /file'])(
  '拒绝不安全路径 %s', (path) => {
    expect(() => includeParts(path)).toThrow(/路径不安全/);
  },
);

describe('工作树文件复制', () => {
  let base: string;
  let main: string;
  let current: string;

  beforeEach(() => {
    base = mkdtempSync(join(tmpdir(), 'metapi-p0a-copy-'));
    main = join(base, 'main');
    current = join(base, 'current');
    mkdirSync(main);
    mkdirSync(current);
  });
  afterEach(() => rmSync(base, { recursive: true, force: true }));

  it('源缺失时跳过，复制时创建目录，再次运行保留本地内容', () => {
    const file = 'local/.env';
    expect(copyIncludedFile(main, current, file)).toContain('跳过');
    expect(existsSync(join(current, 'local'))).toBe(false);
    mkdirSync(join(main, 'local'));
    writeFileSync(join(main, file), 'EXAMPLE=source');
    expect(copyIncludedFile(main, current, file)).toBe('已复制');
    const target = join(current, file);
    expect(readFileSync(target, 'utf8')).toBe('EXAMPLE=source');
    writeFileSync(target, 'EXAMPLE=local');
    expect(copyIncludedFile(main, current, file)).toContain('跳过');
    expect(readFileSync(target, 'utf8')).toBe('EXAMPLE=local');
  });

  it('拒绝复制整个目录', () => {
    mkdirSync(join(main, 'local'));
    expect(() => copyIncludedFile(main, current, 'local')).toThrow(/普通文件/);
  });

  it.each(['main', 'current'])('拒绝 %s 路径中的目录链接', (side) => {
    const outside = join(base, 'outside');
    mkdirSync(outside);
    const source = side === 'main' ? outside : join(main, 'local');
    if (side === 'current') mkdirSync(source);
    writeFileSync(join(source, '.env'), 'EXAMPLE=source');
    symlinkSync(outside, join(base, side, 'local'), 'junction');
    expect(() => copyIncludedFile(main, current, 'local/.env')).toThrow(/软链接/);
    if (side === 'current') expect(existsSync(join(outside, '.env'))).toBe(false);
  });

  it.skipIf(process.platform === 'win32')('拒绝文件链接和悬空目标链接', () => {
    writeFileSync(join(main, '.env'), 'EXAMPLE=source');
    symlinkSync('.env', join(main, 'link'));
    expect(() => copyIncludedFile(main, current, 'link')).toThrow(/软链接/);
    symlinkSync('../missing', join(current, '.env'));
    expect(() => copyIncludedFile(main, current, '.env')).toThrow(/软链接/);
    expect(existsSync(join(base, 'missing'))).toBe(false);
  });
});
