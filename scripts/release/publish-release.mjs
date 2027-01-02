import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, readdirSync } from 'node:fs';
import { basename } from 'node:path';
import { pathToFileURL } from 'node:url';
import { listReleases } from './highest-stable-tag.mjs';

function releaseFiles(tag) {
  const desktop = readdirSync('release-assets');
  if (!desktop.length) throw new Error('Missing desktop release assets');
  const files = [
    ...desktop.map(name => `release-assets/${name}`),
    ...['amd64', 'arm64'].map(arch => `server-assets/metapi-server-${tag}-linux-${arch}.tar.gz`),
    'server-assets/checksums.txt',
    'server-assets/checksums.txt.sigstore.json',
  ];
  for (const path of files) {
    const file = lstatSync(path);
    if (!file.isFile() || !file.size) throw new Error(`Missing or empty release asset: ${path}`);
  }
  return files;
}

async function publish() {
  const { GITHUB_REPOSITORY: repository, GH_TOKEN: token, RELEASE_TAG: tag, PRERELEASE: prerelease } = process.env;
  if (!repository || !token || !tag || !['true', 'false'].includes(prerelease)) {
    throw new Error('Missing release information');
  }
  const files = releaseFiles(tag);
  // 发布任务有写权限，列表同时包含草稿。查询失败不能当作尚未创建。
  const releases = (await listReleases({ repository, token })).flat().filter(item => item.tag_name === tag);
  const [release] = releases;
  if (releases.length > 1 || (release && typeof release.draft !== 'boolean')) {
    throw new Error(`Cannot determine release state for ${tag}`);
  }
  if (release?.draft === false) {
    // 镜像推广失败后可以单独重跑。公开资产和 Latest 状态都留在原处。
    if (!Array.isArray(release.assets)) throw new Error(`Missing asset list for ${tag}`);
    for (const file of files) {
      const name = basename(file);
      const matches = release.assets.filter(asset => asset.name === name);
      if (matches.length !== 1 || matches[0].state !== 'uploaded' || !(matches[0].size > 0)) {
        throw new Error(`Published release asset is missing or incomplete: ${name}`);
      }
    }
    return;
  }

  const gh = (command, ...args) => execFileSync('gh', ['release', command, tag, ...args], { stdio: 'inherit' });
  // Latest 由镜像推广步骤在两个架构都可用后设置。
  const flags = [`--prerelease=${prerelease}`, '--latest=false'];
  if (!release) {
    const notes = `docs/releases/${tag}.md`;
    gh('create', '--verify-tag', '--draft', ...flags, ...(existsSync(notes) ? ['--notes-file', notes] : []), '--generate-notes');
  }
  gh('upload', ...files, ...(release ? ['--clobber'] : []));
  gh('edit', '--draft=false', ...flags);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await publish();
