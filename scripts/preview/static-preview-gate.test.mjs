import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, expect, it, vi } from 'vitest';
import { commentPreview, downloadPreview, readAliases, resolvePreview } from './static-preview-gate.mjs';

const sha = 'a'.repeat(40);
const repo = { owner: 'example', repo: 'project' };
const head = { full_name: 'example/project' };
const zip = Buffer.from('synthetic artifact');
const docs = 'https://pr-42-metapi-docs-preview.example.workers.dev';
const storybook = 'https://pr-42-metapi-storybook-preview.example.workers.dev';
const demo = 'https://pr-42-metapi-demo-preview.example.workers.dev';
const marker = '<!-- metapi-static-preview -->';
const bot = { login: 'github-actions[bot]', type: 'Bot' };

function fixture() {
  const run = {
    id: 17, event: 'pull_request', path: '.github/workflows/ci.yml', conclusion: 'success',
    head_repository: head, head_branch: 'feature/test', head_sha: sha,
  };
  const context = { repo, payload: { workflow_run: run, action: 'completed' } };
  const pulls = [{ number: 42, state: 'open', head: { repo: head, ref: run.head_branch, sha }, base: { repo: head } }];
  const artifacts = [{
    id: 67, name: 'static-preview', expired: false, size_in_bytes: zip.length,
    digest: 'sha256:' + createHash('sha256').update(zip).digest('hex'),
  }];
  const comments = [];
  const issues = { listComments: () => comments, createComment: vi.fn(), updateComment: vi.fn() };
  const actions = { listWorkflowRunArtifacts: () => artifacts, downloadArtifact: vi.fn(async () => ({ data: zip })) };
  const github = {
    paginate: vi.fn(async method => method()),
    rest: { pulls: { list: () => pulls }, actions, issues },
  };
  return { run, pulls, artifacts, comments, context, github, issues, actions };
}

it('resolves one open PR and the artifact of the triggering CI run only', async () => {
  const { context, github, artifacts } = fixture();
  expect(await resolvePreview(context, github)).toEqual({ number: 42, sha, artifact: artifacts[0] });
  expect(github.paginate.mock.calls.map(call => call[1])).toEqual([
    { ...repo, head: 'example:feature/test', state: 'open', per_page: 100 },
    { ...repo, run_id: 17, name: 'static-preview', per_page: 100 },
  ]);
});

const dependabot = { login: 'dependabot[bot]', type: 'Bot' };
const maintainer = { login: 'maintainer', type: 'User' };

it.each([
  ['Dependabot PR author', dependabot, maintainer, maintainer],
  ['bot actor on a human PR', maintainer, bot, bot],
  ['maintainer rerunning a Dependabot run', maintainer, dependabot, maintainer],
  ['bot rerunning a human run', maintainer, maintainer, bot],
])('skips %s before listing artifacts', async (_, author, actor, triggeringActor) => {
  const { context, github, run, pulls, actions } = fixture();
  pulls[0].user = author;
  run.actor = actor;
  run.triggering_actor = triggeringActor;
  const listArtifacts = vi.spyOn(actions, 'listWorkflowRunArtifacts');

  expect(await resolvePreview(context, github)).toBeNull();
  expect(listArtifacts).not.toHaveBeenCalled();
});

it.each([
  ['push', f => { f.run.event = 'push'; }],
  ['different CI', f => { f.run.path = '.github/workflows/other.yml'; }],
  ['fork run', f => { f.run.head_repository = { full_name: 'fork/project' }; }],
  ['cancelled', f => { f.run.conclusion = 'cancelled'; }],
  ['failed', f => { f.run.conclusion = 'failure'; }],
  ['invalid SHA', f => { f.run.head_sha = 'invalid'; }],
  ['no PR', f => f.pulls.pop()],
  ['closed', f => { f.pulls[0].state = 'closed'; }],
  ['fork PR', f => { f.pulls[0].head.repo = { full_name: 'fork/project' }; }],
  ['stale head', f => { f.pulls[0].head.sha = 'b'.repeat(40); }],
  ['ambiguous PR', f => f.pulls.push({ ...f.pulls[0], number: 43 })],
  ['invalid number', f => { f.pulls[0].number = '42\n'; }],
  ['zero artifacts', f => f.artifacts.pop()],
  ['two artifacts', f => f.artifacts.push({ ...f.artifacts[0], id: 68 })],
  ['other name', f => { f.artifacts[0].name = 'other'; }],
  ['expired', f => { f.artifacts[0].expired = true; }],
  ['too large', f => { f.artifacts[0].size_in_bytes = 129 * 1024 * 1024; }],
  ['missing digest', f => { delete f.artifacts[0].digest; }],
])('skips %s without side effects', async (_, change) => {
  const f = fixture();
  change(f);
  expect(await resolvePreview(f.context, f.github)).toBeNull();
  expect(await downloadPreview(f.context, f.github, 42)).toBe(false);
  expect(await commentPreview(f.context, f.github, 42, { docs, storybook, demo })).toBe(false);
  expect(f.actions.downloadArtifact).not.toHaveBeenCalled();
  expect(f.issues.createComment).not.toHaveBeenCalled();
  expect(f.issues.updateComment).not.toHaveBeenCalled();
});

let directory;
afterEach(() => {
  if (directory) rmSync(directory, { recursive: true, force: true });
  directory = undefined;
});

it('checks the download digest before writing to a fixed path', async () => {
  const { context, github, actions } = fixture();
  directory = mkdtempSync(join(tmpdir(), 'metapi-p16-'));
  actions.downloadArtifact.mockResolvedValueOnce({ data: Buffer.from('wrong') });
  expect(await downloadPreview(context, github, 42, directory)).toBe(false);
  expect(await downloadPreview(context, github, 42, directory)).toBe(true);
  expect(actions.downloadArtifact).toHaveBeenCalledWith({ ...repo, artifact_id: 67, archive_format: 'zip' });
  expect(readFileSync(join(directory, 'static-preview.zip'))).toEqual(zip);
});

it.each([
  undefined, docs.replace('https:', 'http:'), docs.replace('workers.dev', 'example.org'),
  docs + '.example.org', docs + '/other', docs + '?x', docs + '#x',
  docs.replace('pr-42', 'pr-43'), docs.replace('pr-42', 'user@pr-42'), storybook,
])('does not post an unexpected alias %s', async url => {
  const { context, github, issues } = fixture();
  expect(await commentPreview(context, github, 42, { docs: url, storybook, demo })).toBe(false);
  expect(issues.createComment).not.toHaveBeenCalled();
});

it.each([undefined, storybook, demo.replace('pr-42', 'pr-43'), demo + '/extra'])(
  'requires a valid demo link before updating any comment: %s', async url => {
    const { context, github, issues } = fixture();
    expect(await commentPreview(context, github, 42, { docs, storybook, demo: url })).toBe(false);
    expect(github.paginate).not.toHaveBeenCalled();
    expect(issues.updateComment).not.toHaveBeenCalled();
    expect(issues.createComment).not.toHaveBeenCalled();
  },
);

it('creates a comment using just the three alias records and the current SHA', async () => {
  const { context, github, comments, issues } = fixture();
  directory = mkdtempSync(join(tmpdir(), 'metapi-p16-'));
  for (const [site, url] of Object.entries({ docs, storybook, demo })) {
    writeFileSync(join(directory, site + '.ndjson'), JSON.stringify({
      type: 'version-upload', worker_name: `metapi-${site}-preview`, version_id: 'test',
      preview_url: 'not-an-alias', preview_alias_url: url,
    }) + '\n');
  }
  comments.push({ user: { ...bot, login: 'other[bot]' }, body: marker });
  expect(await commentPreview(context, github, 42, readAliases(directory))).toBe(true);
  expect(issues.createComment).toHaveBeenCalledWith({
    ...repo, issue_number: 42,
    body: `${marker}\n静态预览 · \`${sha}\`\n\n[文档](${docs}) · [Storybook](${storybook}) · [演示](${demo})`,
  });
});

it('updates the previous marked bot comment instead of creating another', async () => {
  const { context, github, comments, issues } = fixture();
  comments.push({ id: 10, user: bot, body: 'different job' }, { id: 11, user: bot, body: marker + '\nold' });
  expect(await commentPreview(context, github, 42, { docs, storybook, demo })).toBe(true);
  expect(issues.updateComment).toHaveBeenCalledWith({ ...repo, comment_id: 11, body: expect.stringContaining(sha) });
  expect(issues.createComment).not.toHaveBeenCalled();
});

it('does not cancel in-progress static preview deployments from older gates', () => {
  const workflow = readFileSync(new URL('../../.github/workflows/static-preview.yml', import.meta.url), 'utf8');
  expect(workflow).toContain('cancel-in-progress: false');
  expect(workflow).not.toContain('cancel-in-progress: true');
});
