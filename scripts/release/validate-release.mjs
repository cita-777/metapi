import { appendFileSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseReleaseVersion } from '../runtime/update-contract.mjs';

export function validateRelease(tag, packageVersion) {
  const version = parseReleaseVersion(packageVersion);
  if (!version || packageVersion !== version.normalized) throw new Error('Invalid package.json release version');
  if (tag !== undefined && tag !== `v${version.normalized}`) {
    throw new Error('Expected vX.Y.Z or vX.Y.Z-dev.N matching package.json');
  }
  return { version: version.normalized, channel: version.channel, prerelease: version.channel === 'development' };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { version } = JSON.parse(readFileSync('package.json', 'utf8'));
  const result = validateRelease(process.env.RELEASE_TAG || undefined, version);
  if (process.env.GITHUB_OUTPUT) {
    appendFileSync(process.env.GITHUB_OUTPUT, Object.entries(result).map(([key, value]) => `${key}=${value}\n`).join(''));
  }
  console.log(JSON.stringify(result));
}
