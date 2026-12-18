import { expect, it } from 'vitest';
import { skipInstall } from './install-git-hooks.mjs';
import { fragmentCheckArgs } from './pre-commit.mjs';
import { runCli } from '../release/changelog-fragments.mjs';
import { checkNodeVersion } from './node-version-check.mjs';

it('按 NUL 切分暂存路径，只保留直接位于 changelog.d 的片段，保留待报错的文件名', () => {
  const diff = [
    'changelog.d/README.md', 'changelog.d/child/a.md', 'changelog.d/note.txt',
    'docs/changelog.d/other.md', 'changelog.d/a b.md', 'changelog.d/新\n增.md', '',
  ].join('\0');
  expect(fragmentCheckArgs(diff)).toEqual(['check', 'changelog.d/a b.md', 'changelog.d/新\n增.md']);
});

it('没有候选片段时不触发全目录校验', () => {
  expect(fragmentCheckArgs('')).toBeNull();
  expect(fragmentCheckArgs('changelog.d/README.md\0')).toBeNull();
});

it('片段检查使用指定的暂存正文，保留文件名和行号', () => {
  const errors: string[] = [];
  const options = { log: () => {}, error: (line: string) => errors.push(line) };
  const args = ['check', 'changelog.d/staged.md'];
  expect(runCli(args, { ...options, read: () => '### 新增\n- 新功能' })).toBe(0);
  expect(runCli(args, { ...options, read: () => '### 新增\n- new' })).toBe(1);
  expect(errors[0]).toMatch(/staged\.md:2:.*中文/);
});

it('在 CI 或显式跳过安装时保留 Git 配置', () => {
  expect(skipInstall({ CI: 'true' })).toBe(true);
  expect(skipInstall({ CI: '' })).toBe(true);
  expect(skipInstall({ METAPI_SKIP_GIT_HOOKS: '1' })).toBe(true);
  expect(skipInstall({ METAPI_SKIP_GIT_HOOKS: '0' })).toBe(false);
  expect(skipInstall({})).toBe(false);
});

it('hook 的 Node 版本提示指向重新提交', () => {
  expect(() => checkNodeVersion('26', 'v25.9.0')).toThrow(/fnm use.*重新提交/);
});
