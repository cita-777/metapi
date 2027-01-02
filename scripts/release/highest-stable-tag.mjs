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

export async function listReleases({ repository, token, fetchImpl = fetch }) {
  const pages = [];
  for (let page = 1; ; page += 1) {
    const response = await fetchImpl(`https://api.github.com/repos/${repository}/releases?per_page=100&page=${page}`, {
      headers: { accept: 'application/vnd.github+json', authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(30_000),
    });
    if (!response.ok) throw new Error(`Listing releases failed: HTTP ${response.status}`);
    const releases = await response.json();
    if (!Array.isArray(releases) || releases.some(item => typeof item?.tag_name !== 'string')) {
      throw new Error('Invalid release list');
    }
    pages.push(releases);
    if (releases.length < 100) return pages;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { REPOSITORY: repository, GH_TOKEN: token } = process.env;
  if (!repository || !token) throw new Error('REPOSITORY and GH_TOKEN are required');
  const tag = highestStableTag(await listReleases({ repository, token }));
  if (!tag) throw new Error('No published stable release found');
  console.log(tag);
}
