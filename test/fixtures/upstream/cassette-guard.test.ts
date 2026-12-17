import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { checkCassette, findLeaks, parseCassette, redactExchanges, serializeCassette } from './cassette.mjs';

// 提交前的守卫：cassettes/ 里每个文件都要过一遍凭据、账号和长随机串扫描。
const directory = fileURLToPath(new URL('./cassettes/', import.meta.url));
const NAME = /^[a-z0-9]+(?:-[a-z0-9]+)*--[a-z0-9]+(?:-[a-z0-9]+)*\.jsonl$/;
const entries = readdirSync(directory, { withFileTypes: true });
const cassettes = entries.filter((entry) => entry.isFile() && NAME.test(entry.name)).map((entry) => entry.name);

it('holds only the README and cassettes named <protocol>--<scenario>.jsonl', () => {
  // 出现 .failed 说明有一次录制没通过写入前检查：按 README 处理后删掉再提交。
  const unexpected = entries.filter((entry) => !entry.isFile() || (entry.name !== 'README.md' && !NAME.test(entry.name)));
  expect(unexpected.map((entry) => entry.name)).toEqual([]);
  expect(cassettes.length).toBeGreaterThanOrEqual(3);
});

it('keeps the README free of credential shapes', () => {
  expect(findLeaks({ readme: readFileSync(join(directory, 'README.md'), 'utf8') })).toEqual([]);
});

describe.each(cassettes)('%s', (name) => {
  const text = readFileSync(join(directory, name), 'utf8');

  it('contains no credential, account or random-token shapes', () => {
    expect(checkCassette(parseCassette(text), { text })).toEqual([]);
  });

  it('is already redacted, so redacting it again changes nothing', () => {
    expect(serializeCassette(redactExchanges(parseCassette(text)))).toBe(text);
  });
});
