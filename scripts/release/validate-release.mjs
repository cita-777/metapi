import { appendFileSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolveWebRelease } from './web-release.mjs';

export function validateRelease(tag, packageVersion) {
  const version = resolveWebRelease(packageVersion);
  if (tag !== undefined && tag !== `v${version.normalized}`) {
    throw new Error('Expected vX.Y.Z or vX.Y.Z-dev.N matching package.json');
  }
  return { version: version.normalized, channel: version.channel, prerelease: version.channel === 'development' };
}

// 手工镜像允许自定义标签。带完整版本号的标签也会成为对外的版本声明。
export function validateVersionedTag(label, packageVersion) {
  const tag = label.replace(/-(?:amd64|arm64)$/, '');
  if (/^v?\d+\.\d+\.\d+(?:-|$)/.test(tag)) {
    validateRelease(tag.startsWith('v') ? tag : `v${tag}`, packageVersion);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { version } = JSON.parse(readFileSync('package.json', 'utf8'));
  const result = validateRelease(process.env.RELEASE_TAG || undefined, version);
  for (const tag of [process.env.RELEASE_IMAGE_TAG, process.env.RELEASE_SOURCE_TAG]) {
    if (tag) validateVersionedTag(tag, version);
  }
  if (process.env.GITHUB_OUTPUT) {
    appendFileSync(process.env.GITHUB_OUTPUT, Object.entries(result).map(([key, value]) => `${key}=${value}\n`).join(''));
  }
  console.log(JSON.stringify(result));
}
