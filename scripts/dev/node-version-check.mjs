import { readFileSync } from 'node:fs';

export function parseNodeMajor(version) {
  const match = /^v?(\d+)(?:\.\d+){0,2}$/.exec(version.trim());
  if (!match || !Number.isSafeInteger(Number(match[1]))) {
    throw new Error('.nvmrc 必须是数字版本（主版本或完整版本，可带 v 前缀）。');
  }
  return Number(match[1]);
}

// 提示按 POSIX shell 引用参数，便于直接复制重试。
function quoteArg(arg) {
  return /^[\w./:=@%+,-]+$/.test(arg) ? arg : `'${arg.replaceAll("'", `'\\''`)}'`;
}

export function checkNodeVersion(nvmrc, current, script, args = []) {
  const required = parseNodeMajor(nvmrc);
  if (parseNodeMajor(current) !== required) {
    const hint = `当前 Node.js ${current}，.nvmrc 要求主版本 ${required}。请执行 fnm use 或 nvm use`;
    if (!script) throw new Error(`${hint} 后重新提交。`);
    // 保留原始参数，例如 test:related 的文件和 Vitest 参数，否则重试会缺参数。
    const retry = [`fnm exec --using=${required} npm run ${script}`, ...(args.length ? ['--', ...args.map(quoteArg)] : [])];
    throw new Error(`${hint}，或直接运行：${retry.join(' ')}`);
  }
  return required;
}

export function requireProjectNode(script, args = []) {
  return checkNodeVersion(readFileSync('.nvmrc', 'utf8'), process.version, script, args);
}
