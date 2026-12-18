import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sites } from './check-preview-worker-config.mjs';

const marker = '<!-- metapi-static-preview -->';
// 评论按 sites 的顺序列出链接；新增站点时必须同时给出显示名。
const labels = { docs: '文档', storybook: 'Storybook', demo: '演示' };
const validId = id => Number.isSafeInteger(id) && id > 0;
const validSha = sha => typeof sha === 'string' && /^[0-9a-f]{40}$/.test(sha);

export async function resolvePreview({ payload, repo }, github) {
  const run = payload.workflow_run;
  const repository = `${repo.owner}/${repo.repo}`;
  if (payload.action !== 'completed' || run?.event !== 'pull_request'
    || run.path !== '.github/workflows/ci.yml' || run.conclusion !== 'success'
    || run.actor?.type === 'Bot' || run.triggering_actor?.type === 'Bot'
    || run.head_repository?.full_name !== repository || !validSha(run.head_sha)
    || !validId(run.id) || !run.head_branch) return null;

  const pulls = await github.paginate(github.rest.pulls.list, {
    ...repo, state: 'open', head: `${repo.owner}:${run.head_branch}`, per_page: 100,
  });
  const open = pulls.filter(pr => pr.state === 'open' && pr.head?.ref === run.head_branch
    && pr.head.repo?.full_name === repository && pr.base?.repo?.full_name === repository);
  if (open.length !== 1 || !validId(open[0].number) || open[0].head.sha !== run.head_sha) return null;
  if (open[0].user?.type === 'Bot') return null;

  const artifacts = await github.paginate(github.rest.actions.listWorkflowRunArtifacts, {
    ...repo, run_id: run.id, name: 'static-preview', per_page: 100,
  });
  const matches = artifacts.filter(item => item.name === 'static-preview');
  const [artifact] = matches;
  if (matches.length !== 1 || !validId(artifact.id) || artifact.expired !== false
    || !validId(artifact.size_in_bytes) || artifact.size_in_bytes > 128 * 1024 * 1024
    || !/^sha256:[0-9a-f]{64}$/.test(artifact.digest)) return null;
  return { number: open[0].number, sha: run.head_sha, artifact };
}

export async function downloadPreview(context, github, expected, directory) {
  const target = await resolvePreview(context, github);
  if (!target || target.number !== expected) return false;
  const { artifact } = target;
  const { data } = await github.rest.actions.downloadArtifact({
    ...context.repo, artifact_id: artifact.id, archive_format: 'zip',
  });
  const zip = Buffer.from(data);
  if ('sha256:' + createHash('sha256').update(zip).digest('hex') !== artifact.digest) return false;
  writeFileSync(join(directory, 'static-preview.zip'), zip, { flag: 'wx' });
  return true;
}

export function aliasUrl(site, number, url) {
  if (!sites.includes(site) || !validId(number) || typeof url !== 'string') return null;
  const prefix = `https://pr-${number}-metapi-${site}-preview.`;
  return url.startsWith(prefix) && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.workers\.dev\/?$/.test(url.slice(prefix.length))
    ? url : null;
}

export function readAliases(directory) {
  const urls = {};
  for (const site of sites) {
    const rows = readFileSync(join(directory, site + '.ndjson'), 'utf8').trim().split('\n')
      .map(line => JSON.parse(line)).filter(record => record.type === 'version-upload');
    if (rows.length === 1 && rows[0].worker_name === `metapi-${site}-preview` && rows[0].version_id) {
      urls[site] = rows[0].preview_alias_url;
    }
  }
  return urls;
}

export async function commentPreview(context, github, number, urls) {
  const links = sites.map(site => [labels[site], aliasUrl(site, number, urls?.[site])]);
  if (links.some(([label, url]) => !label || !url)) return false;
  const target = await resolvePreview(context, github);
  if (!target || target.number !== number) return false;

  const { repo } = context;
  const issues = github.rest.issues;
  const comments = await github.paginate(issues.listComments, {
    ...repo, issue_number: number, per_page: 100,
  });
  const previous = comments.find(item => item.user?.login === 'github-actions[bot]'
    && item.user.type === 'Bot' && item.body?.startsWith(marker));
  const body = [
    marker,
    `静态预览 · \`${target.sha}\``,
    '',
    links.map(([label, url]) => `[${label}](${url})`).join(' · '),
  ].join('\n');
  if (previous) {
    await issues.updateComment({ ...repo, comment_id: previous.id, body });
  } else {
    await issues.createComment({ ...repo, issue_number: number, body });
  }
  return true;
}
