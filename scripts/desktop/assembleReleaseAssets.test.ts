import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { dump, load } from 'js-yaml';
import { afterEach, describe, expect, it } from 'vitest';
import { assembleReleaseAssets } from './assembleReleaseAssets.mjs';

const tempDirs: string[] = [];

function createDesktopArtifacts({
  version = '1.4.0',
  channel = 'stable',
  manifestName = 'latest-mac.yml',
} = {}) {
  const inputDir = mkdtempSync(join(tmpdir(), 'metapi-desktop-assets-'));
  tempDirs.push(inputDir);
  const outputDir = join(inputDir, 'release-assets');
  const runId = '1234';
  const targetDir = (target: string) => join(inputDir, `metapi-desktop-${runId}-${target}`);

  for (const [target, names] of [
    ['linux-x64', [`metapi-${version}-linux-x64.AppImage`, 'latest-linux.yml']],
    ['windows-x64', [`metapi-${version}-win-x64.exe`, 'dev.yml']],
  ] as const) {
    mkdirSync(targetDir(target));
    for (const name of names) writeFileSync(join(targetDir(target), name), name);
  }

  const macFiles = Object.fromEntries(['x64', 'arm64'].map((arch) => {
    const path = targetDir(`mac-${arch}`);
    mkdirSync(path);
    const files = ['zip', 'dmg'].map((extension) => ({
      url: `metapi-${version}-mac-${arch}.${extension}`,
      sha512: `${arch}-${extension}-digest`,
      size: 200,
    }));
    for (const file of files) writeFileSync(join(path, file.url), file.url);
    writeFileSync(join(path, `${files[0].url}.blockmap`), 'blockmap');
    writeFileSync(join(path, manifestName), dump({
      version,
      files,
      path: files[0].url,
      sha512: files[0].sha512,
      releaseDate: '2026-12-03T00:00:00.000Z',
    }));
    return [arch, files];
  }));

  return { outputDir, targetDir, macFiles, assembly: { inputDir, outputDir, runId, version, channel } };
}

afterEach(() => {
  for (const path of tempDirs.splice(0)) rmSync(path, { recursive: true, force: true });
});

describe('assembleReleaseAssets', () => {
  it.each([
    { version: '1.4.0', channel: 'stable', manifestName: 'latest-mac.yml' },
    { version: '1.5.0-dev.1', channel: 'development', manifestName: 'latest-mac.yml' },
    { version: '1.5.0-dev.1', channel: 'development', manifestName: 'dev-mac.yml' },
  ])('assembles two macOS architectures for $version ($manifestName)', (release) => {
    const { outputDir, macFiles, assembly } = createDesktopArtifacts(release);

    assembleReleaseAssets(assembly);

    const manifest = load(readFileSync(join(outputDir, release.manifestName), 'utf8'));
    expect(manifest).toEqual({
      version: release.version,
      files: [...macFiles.x64, ...macFiles.arm64],
      path: macFiles.x64[0].url,
      sha512: macFiles.x64[0].sha512,
      releaseDate: '2026-12-03T00:00:00.000Z',
    });
    expect(readdirSync(outputDir).sort()).toEqual([
      release.manifestName,
      `metapi-${release.version}-linux-x64.AppImage`,
      `metapi-${release.version}-win-x64.exe`,
      'latest-linux.yml',
      'dev.yml',
      ...Object.values(macFiles).flatMap(([zip, dmg]) => [zip.url, dmg.url, `${zip.url}.blockmap`]),
    ].sort());
  });

  it('rejects an updater manifest from a different version', () => {
    const { targetDir, assembly } = createDesktopArtifacts();
    const path = join(targetDir('mac-arm64'), 'latest-mac.yml');
    writeFileSync(path, readFileSync(path, 'utf8').replace('version: 1.4.0', 'version: 1.3.1'));

    expect(() => assembleReleaseAssets(assembly)).toThrow('Expected version 1.4.0 in mac-arm64');
  });

  it('rejects an updater manifest referencing a missing binary', () => {
    const { targetDir, macFiles, assembly } = createDesktopArtifacts();
    rmSync(join(targetDir('mac-arm64'), macFiles.arm64[0].url));

    expect(() => assembleReleaseAssets(assembly)).toThrow('Invalid file references in mac-arm64');
  });

  it('rejects a ZIP for the wrong architecture even when the file exists', () => {
    const { targetDir, macFiles, assembly } = createDesktopArtifacts();
    const path = targetDir('mac-arm64');
    const x64Zip = macFiles.x64[0].url;
    writeFileSync(join(path, x64Zip), 'incorrect arch');
    const manifest = join(path, 'latest-mac.yml');
    writeFileSync(manifest, readFileSync(manifest, 'utf8').replaceAll(macFiles.arm64[0].url, x64Zip));

    expect(() => assembleReleaseAssets(assembly)).toThrow('Missing mac-arm64 ZIP reference');
  });
});
