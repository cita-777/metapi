import {
  constants,
  copyFileSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { dump, load } from 'js-yaml';

const DESKTOP_TARGETS = ['linux-x64', 'windows-x64', 'mac-x64', 'mac-arm64'];
const MAC_MANIFEST_NAMES = ['latest-mac.yml', 'dev-mac.yml'];

function readMacUpdateInfo(artifact, manifestName, version, arch) {
  if (!artifact.files.includes(manifestName)) {
    throw new Error(`Missing ${manifestName} in mac-${arch} artifact`);
  }
  const manifest = load(readFileSync(join(artifact.path, manifestName), 'utf8'));
  if (manifest?.version !== version) {
    throw new Error(`Expected version ${version} in mac-${arch}/${manifestName}, got ${manifest?.version}`);
  }
  if (!Array.isArray(manifest.files) || !manifest.files.every((file) =>
    typeof file?.sha512 === 'string' && file.sha512 && artifact.files.includes(file.url)
  )) {
    throw new Error(`Invalid file references in mac-${arch}/${manifestName}`);
  }
  const zip = manifest.files.find((file) => file.url.endsWith(`-mac-${arch}.zip`));
  if (!zip) {
    throw new Error(`Missing mac-${arch} ZIP reference in ${manifestName}`);
  }
  return { manifest, zip };
}

export function assembleReleaseAssets({ inputDir, outputDir, runId, version, channel }) {
  const artifacts = Object.fromEntries(DESKTOP_TARGETS.map((target) => {
    const path = join(inputDir, `metapi-desktop-${runId}-${target}`);
    const files = readdirSync(path, { withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => entry.name);
    return [target, { path, files }];
  }));

  const macX64 = artifacts['mac-x64'];
  const macArm64 = artifacts['mac-arm64'];
  const macManifestNames = MAC_MANIFEST_NAMES.filter((name) =>
    macX64.files.includes(name) || macArm64.files.includes(name),
  );
  // GitHub 的开发版也可能生成 latest-mac.yml，更新客户端会回退读取该文件。
  if (!macManifestNames.includes('latest-mac.yml')
    && (channel !== 'development' || !macManifestNames.includes('dev-mac.yml'))) {
    throw new Error(`Missing macOS update metadata for the ${channel} channel`);
  }
  const macManifests = macManifestNames.map((name) => {
    const x64 = readMacUpdateInfo(macX64, name, version, 'x64');
    const arm64 = readMacUpdateInfo(macArm64, name, version, 'arm64');
    return [name, {
      ...x64.manifest,
      files: [...x64.manifest.files, ...arm64.manifest.files],
      path: x64.zip.url,
      sha512: x64.zip.sha512,
    }];
  });

  mkdirSync(outputDir, { recursive: true });
  for (const [target, artifact] of Object.entries(artifacts)) {
    for (const name of artifact.files) {
      if (target.startsWith('mac-') && MAC_MANIFEST_NAMES.includes(name)) continue;
      copyFileSync(join(artifact.path, name), join(outputDir, name), constants.COPYFILE_EXCL);
    }
  }
  for (const [name, manifest] of macManifests) {
    writeFileSync(join(outputDir, name), dump(manifest, { lineWidth: -1 }), { flag: 'wx' });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [inputDir, outputDir, runId, version, channel] = process.argv.slice(2);
  if (!inputDir || !outputDir || !runId || !version || !channel) {
    throw new Error('Usage: assembleReleaseAssets.mjs <input-dir> <output-dir> <run-id> <version> <channel>');
  }
  assembleReleaseAssets({ inputDir, outputDir, runId, version, channel });
}
