import { readFileSync } from 'node:fs';

export function parseNodeMajor(version) {
  const match = /^v?(\d+)(?:\.\d+){0,2}$/.exec(version.trim());
  if (!match || !Number.isSafeInteger(Number(match[1]))) {
    throw new Error('.nvmrc 必须是数字版本（主版本或完整版本，可带 v 前缀）。');
  }
  return Number(match[1]);
}

export function checkNodeVersion(nvmrc, current, script) {
  const required = parseNodeMajor(nvmrc);
  if (parseNodeMajor(current) !== required) {
    throw new Error(
      `当前 Node.js ${current}，.nvmrc 要求主版本 ${required}。请执行 fnm use、nvm use，`
      + `或直接运行 fnm exec --using=${required} npm run ${script}。`,
    );
  }
  return required;
}

export function requireProjectNode(script) {
  return checkNodeVersion(readFileSync('.nvmrc', 'utf8'), process.version, script);
}
