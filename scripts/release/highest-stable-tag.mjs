import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export function highestStableTag(pages) {
  const versions = pages.flat().flatMap((release) => {
    if (release.draft !== false || release.prerelease !== false) return [];
    const match = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.exec(release.tag_name);
    return match ? [{ tag: match[0], parts: match.slice(1).map(BigInt) }] : [];
  });
  versions.sort((left, right) => {
    const firstDifference = left.parts.findIndex((part, index) => part !== right.parts[index]);
    return firstDifference < 0 ? 0 : left.parts[firstDifference] > right.parts[firstDifference] ? -1 : 1;
  });
  return versions[0]?.tag ?? '';
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(highestStableTag(JSON.parse(readFileSync(0, 'utf8'))));
}
