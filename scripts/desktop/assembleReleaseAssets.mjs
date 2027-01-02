import { createHash } from 'node:crypto';
import {
  constants,
  copyFileSync,
  createReadStream,
  mkdirSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { dump, load } from 'js-yaml';

const MANIFEST_SUFFIX = {
  'linux-x64': '-linux.yml',
  'windows-x64': '.yml',
  'mac-x64': '-mac.yml',
  'mac-arm64': '-mac.yml',
};

async function measureFile(path) {
  const hash = createHash('sha512');
  let size = 0;
  for await (const chunk of createReadStream(path)) {
    size += chunk.length;
    hash.update(chunk);
  }
  return { size, sha512: hash.digest('base64') };
}

async function readUpdateInfo(artifact, name, version) {
  const { target, path, files } = artifact;
  const manifest = load(readFileSync(join(path, name), 'utf8'));
  if (manifest?.version !== version) {
    throw new Error(`Expected version ${version} in ${target}/${name}, got ${manifest?.version}`);
  }

  // 以打包器生成的清单为准，各平台的文件名和架构后缀并不相同。
  const invalid = `Invalid file references in ${target}/${name}`;
  if (!Array.isArray(manifest.files) || !manifest.files.length) throw new Error(invalid);
  const referenced = new Map();
  for (const file of manifest.files) {
    if (!files.includes(file?.url) || referenced.has(file.url)) throw new Error(invalid);
    const { size, sha512 } = await measureFile(join(path, file.url));
    if (!size || (file.size !== undefined && file.size !== size) || file.sha512 !== sha512) {
      throw new Error(`Update metadata does not match ${target}/${file.url} in ${name}`);
    }
    referenced.set(file.url, sha512);
  }
  // 旧客户端读取顶层的 path 和 sha512。
  if (manifest.path !== undefined || manifest.sha512 !== undefined) {
    if (!referenced.has(manifest.path) || referenced.get(manifest.path) !== manifest.sha512) throw new Error(invalid);
  }
  return manifest;
}

async function readArtifact(inputDir, runId, target, version, channel) {
  const path = join(inputDir, `metapi-desktop-${runId}-${target}`);
  const files = readdirSync(path, { withFileTypes: true }).filter(entry => entry.isFile()).map(entry => entry.name);
  const suffix = MANIFEST_SUFFIX[target];
  // GitHub 开发版也可能生成 latest 清单，更新客户端会回退读取它。
  if (!files.includes('latest' + suffix) && !(channel === 'development' && files.includes('dev' + suffix))) {
    throw new Error(`Missing ${target} update metadata for the ${channel} channel`);
  }
  const artifact = { target, path, files, manifests: new Map() };
  for (const name of ['latest' + suffix, 'dev' + suffix]) {
    if (files.includes(name)) artifact.manifests.set(name, await readUpdateInfo(artifact, name, version));
  }
  return artifact;
}

function macUpdate(artifact, name, arch) {
  const manifest = artifact.manifests.get(name);
  if (!manifest) throw new Error(`Missing ${name} in mac-${arch} artifact`);
  const zip = manifest.files.find(file => file.url.endsWith(`-mac-${arch}.zip`));
  if (!zip) throw new Error(`Missing mac-${arch} ZIP reference in ${name}`);
  return { manifest, zip };
}

export async function assembleReleaseAssets({ inputDir, outputDir, runId, version, channel }) {
  const artifacts = {};
  for (const target of Object.keys(MANIFEST_SUFFIX)) {
    artifacts[target] = await readArtifact(inputDir, runId, target, version, channel);
  }
  const macX64 = artifacts['mac-x64'];
  const macArm64 = artifacts['mac-arm64'];
  const names = new Set([...macX64.manifests.keys(), ...macArm64.manifests.keys()]);
  const macManifests = new Map();
  for (const name of names) {
    const x64 = macUpdate(macX64, name, 'x64');
    const arm64 = macUpdate(macArm64, name, 'arm64');
    macManifests.set(name, {
      ...x64.manifest,
      files: [...x64.manifest.files, ...arm64.manifest.files],
      path: x64.zip.url,
      sha512: x64.zip.sha512,
    });
  }

  mkdirSync(outputDir, { recursive: true });
  for (const artifact of Object.values(artifacts)) {
    for (const name of artifact.files) {
      if (artifact.target.startsWith('mac-') && macManifests.has(name)) continue;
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
  await assembleReleaseAssets({ inputDir, outputDir, runId, version, channel });
}
