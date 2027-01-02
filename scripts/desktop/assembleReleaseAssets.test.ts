import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { dump, load } from 'js-yaml';
import { describe, expect, it, onTestFinished } from 'vitest';
import { assembleReleaseAssets } from './assembleReleaseAssets.mjs';

function createDesktopArtifacts(version = '1.4.0', channel = 'stable', prefix = 'latest') {
  const inputDir = mkdtempSync(join(tmpdir(), 'metapi-desktop-assets-'));
  onTestFinished(() => rmSync(inputDir, { recursive: true, force: true }));
  const outputDir = join(inputDir, 'release-assets');
  const runId = '1234';
  const targetDir = (target: string) => join(inputDir, `metapi-desktop-${runId}-${target}`);

  function writeTarget(target: string, manifest: string, suffixes: string[]) {
    const path = targetDir(target);
    mkdirSync(path);
    const files = suffixes.map(suffix => {
      const url = `metapi-${version}-${suffix}`;
      writeFileSync(join(path, url), url);
      return { url, size: Buffer.byteLength(url), sha512: createHash('sha512').update(url).digest('base64') };
    });
    writeFileSync(join(path, prefix + manifest), dump({
      version, files, path: files[0].url, sha512: files[0].sha512, releaseDate: '2026-12-03T00:00:00.000Z',
    }));
    return files;
  }

  writeTarget('linux-x64', '-linux.yml', ['linux-x86_64.AppImage', 'linux-amd64.deb', 'linux-x86_64.rpm']);
  writeTarget('windows-x64', '.yml', ['win-x64.exe']);
  writeFileSync(join(targetDir('windows-x64'), `metapi-${version}-win-x64.zip`), 'portable');
  const macFiles = Object.fromEntries(['x64', 'arm64'].map(arch => {
    const files = writeTarget('mac-' + arch, '-mac.yml', [`mac-${arch}.zip`, `mac-${arch}.dmg`]);
    writeFileSync(join(targetDir('mac-' + arch), files[0].url + '.blockmap'), 'blockmap');
    return [arch, files];
  }));
  return { outputDir, targetDir, macFiles, assembly: { inputDir, outputDir, runId, version, channel } };
}

describe('assembleReleaseAssets', () => {
  it.each([
    ['1.4.0', 'stable', 'latest'],
    ['1.5.0-dev.1', 'development', 'latest'],
    ['1.5.0-dev.1', 'development', 'dev'],
  ])('组装 %s 的桌面安装包并合并两种 macOS 架构的清单（%s, %s）', async (version, channel, prefix) => {
    const { outputDir, macFiles, assembly } = createDesktopArtifacts(version, channel, prefix);
    await assembleReleaseAssets(assembly);

    const manifest = load(readFileSync(join(outputDir, prefix + '-mac.yml'), 'utf8'));
    expect(manifest).toEqual({
      version, files: [...macFiles.x64, ...macFiles.arm64],
      path: macFiles.x64[0].url,
      sha512: macFiles.x64[0].sha512,
      releaseDate: '2026-12-03T00:00:00.000Z',
    });
    expect(readdirSync(outputDir).sort()).toEqual([
      prefix + '.yml', prefix + '-linux.yml', prefix + '-mac.yml',
      `metapi-${version}-linux-x86_64.AppImage`, `metapi-${version}-linux-amd64.deb`, `metapi-${version}-linux-x86_64.rpm`,
      `metapi-${version}-win-x64.exe`, `metapi-${version}-win-x64.zip`,
      ...Object.values(macFiles).flatMap(([zip, dmg]) => [zip.url, dmg.url, `${zip.url}.blockmap`]),
    ].sort());
  });

  it.each([
    ['linux-x64', 'metapi-1.4.0-linux-amd64.deb'],
    ['mac-arm64', 'metapi-1.4.0-mac-arm64.zip'],
    ['windows-x64', 'latest.yml'],
  ])('缺少 %s 的 %s 时不生成发布目录', async (target, name) => {
    const { assembly, targetDir, outputDir } = createDesktopArtifacts();
    rmSync(join(targetDir(target), name));
    await expect(assembleReleaseAssets(assembly)).rejects.toThrow(target);
    expect(existsSync(outputDir)).toBe(false);
  });

  it('拒绝大小相同但内容已变的安装包', async () => {
    const { assembly, targetDir } = createDesktopArtifacts();
    const file = 'metapi-1.4.0-win-x64.exe';
    writeFileSync(join(targetDir('windows-x64'), file), 'x'.repeat(file.length));
    await expect(assembleReleaseAssets(assembly)).rejects.toThrow(file);
  });

  it('拒绝混入其他版本的更新清单', async () => {
    const { targetDir, assembly } = createDesktopArtifacts();
    const path = join(targetDir('mac-arm64'), 'latest-mac.yml');
    writeFileSync(path, readFileSync(path, 'utf8').replace('version: 1.4.0', 'version: 1.3.1'));
    await expect(assembleReleaseAssets(assembly)).rejects.toThrow('Expected version 1.4.0 in mac-arm64');
  });

  it('即使文件与摘要一致，也不能把 x64 包当成 arm64 包', async () => {
    const { targetDir, macFiles, assembly } = createDesktopArtifacts();
    const path = targetDir('mac-arm64');
    const zip = macFiles.x64[0];
    writeFileSync(join(path, zip.url), zip.url);
    writeFileSync(join(path, 'latest-mac.yml'), dump({ version: assembly.version, files: [zip] }));
    await expect(assembleReleaseAssets(assembly)).rejects.toThrow('Missing mac-arm64 ZIP reference');
  });
});
