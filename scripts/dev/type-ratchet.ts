/**
 * 服务端类型检查和按文件收紧的 noImplicitAny 基线。
 * fnm exec --using=v25.9.0 npm run typecheck:server
 * fnm exec --using=v25.9.0 npm run types:ratchet -- --write
 *
 * 只在内存中打开 noImplicitAny。普通错误直接失败，隐式 any 按文件和基线比较。
 * 新文件额度为零，超出或低于基线都失败。--write 只收紧已有计数，删除归零项。
 * 调高只能手改基线。全部清零后请在 tsconfig.server.json 中打开该选项。
 */
import { randomUUID } from 'node:crypto';
import { readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative, resolve, sep } from 'node:path';
import ts from 'typescript';

const PROJECT = 'tsconfig.server.json';
const BASELINE = 'scripts/dev/type-baseline.json';

// TypeScript 6.0.3 的 7xxx 主诊断，按开关对照实验筛选，见 type-ratchet.test.ts。
// TS7014 在关闭时也会出现，TS7054 是 TS7053 的子消息。未知码一律按普通错误处理。
export const IMPLICIT_ANY_DIAGNOSTIC_CODES: ReadonlySet<number> = new Set([
  7005, 7006, 7008, 7009, 7010, 7011, 7012, 7013, 7015, 7016, 7017, 7018, 7019, 7020,
  7022, 7023, 7024, 7025, 7026, 7031, 7032, 7033, 7034, 7039, 7051, 7052, 7053, 7055, 7057,
]);

type Counts = Record<string, number>;
type TypeBaseline = { noImplicitAny?: Counts };

function readBaseline(path: string): TypeBaseline {
  const baseline = JSON.parse(readFileSync(path, 'utf8'));
  const isRecord = (value: unknown) => value !== null && typeof value === 'object' && !Array.isArray(value);
  if (!isRecord(baseline) || ('noImplicitAny' in baseline && !isRecord(baseline.noImplicitAny))) {
    throw new Error(`${BASELINE} 应按选项和文件记录计数`);
  }
  for (const [file, count] of Object.entries<number>(baseline.noImplicitAny ?? {})) {
    if (!Number.isSafeInteger(count) || count <= 0) {
      throw new Error(`${BASELINE} 中 ${file} 的计数必须为正整数`);
    }
  }
  return baseline;
}

function writeFileAtomic(filePath: string, content: string) {
  const tmpPath = join(dirname(filePath), `.${basename(filePath)}.${process.pid}.${randomUUID()}.tmp`);
  try {
    writeFileSync(tmpPath, content);
    renameSync(tmpPath, filePath);
  } catch (error) {
    rmSync(tmpPath, { force: true });
    throw error;
  }
}

export function runTypeRatchet({ root, write = false, pretty = false }: {
  root: string;
  write?: boolean;
  pretty?: boolean;
}) {
  const host: ts.FormatDiagnosticsHost = {
    getCanonicalFileName: (file) => ts.sys.useCaseSensitiveFileNames ? file : file.toLowerCase(),
    getCurrentDirectory: () => root,
    getNewLine: () => ts.sys.newLine,
  };
  const format = (diagnostics: readonly ts.Diagnostic[]) => (pretty
    ? ts.formatDiagnosticsWithColorAndContext(diagnostics, host)
    : ts.formatDiagnostics(diagnostics, host)).trimEnd();

  const errors: ts.Diagnostic[] = [];
  const parsed = ts.getParsedCommandLineOfConfigFile(join(root, PROJECT), { noEmit: true }, {
    ...ts.sys,
    onUnRecoverableConfigFileDiagnostic: (diagnostic) => errors.push(diagnostic),
  });
  if (!parsed) return { ok: false, output: format(errors) };
  const enabled = parsed.options.noImplicitAny ?? parsed.options.strict ?? false;
  const configDiagnostics = ts.getConfigFileParsingDiagnostics(parsed);

  const sourceCache = new Map<string, ts.SourceFile | undefined>();
  const baseHost = ts.createCompilerHost(parsed.options);
  const sharedHost: ts.CompilerHost = {
    ...baseHost,
    getSourceFile(fileName, languageVersionOrOptions, onError, shouldCreateNewSourceFile) {
      if (!shouldCreateNewSourceFile && sourceCache.has(fileName)) {
        return sourceCache.get(fileName);
      }
      const sf = baseHost.getSourceFile(fileName, languageVersionOrOptions, onError, shouldCreateNewSourceFile);
      sourceCache.set(fileName, sf);
      return sf;
    },
  };

  if (!enabled) {
    const configuredProgram = ts.createProgram({
      rootNames: parsed.fileNames,
      options: parsed.options,
      projectReferences: parsed.projectReferences,
      configFileParsingDiagnostics: configDiagnostics,
      host: sharedHost,
    });
    const configuredDiagnostics = ts.getPreEmitDiagnostics(configuredProgram);
    if (configuredDiagnostics.length) return { ok: false, output: format(configuredDiagnostics) };
  }

  const ratchetOptions: ts.CompilerOptions = { ...parsed.options, noImplicitAny: true };
  const program = ts.createProgram({
    rootNames: parsed.fileNames,
    options: ratchetOptions,
    projectReferences: parsed.projectReferences,
    configFileParsingDiagnostics: configDiagnostics,
    host: sharedHost,
  });

  const byFile = new Map<string, ts.Diagnostic[]>();
  for (const diagnostic of ts.getPreEmitDiagnostics(program)) {
    if (enabled || !diagnostic.file || !IMPLICIT_ANY_DIAGNOSTIC_CODES.has(diagnostic.code)) {
      errors.push(diagnostic);
      continue;
    }
    const file = relative(root, diagnostic.file.fileName).split(sep).join('/');
    const group = byFile.get(file) ?? [];
    group.push(diagnostic);
    byFile.set(file, group);
  }
  if (errors.length) return { ok: false, output: format(errors) };

  const path = join(root, BASELINE);
  const baseline = readBaseline(path);
  const recorded = baseline.noImplicitAny ?? {};
  const files = new Set([...Object.keys(recorded), ...byFile.keys()]);
  const tightened: Counts = {};
  const increases: string[] = [];
  const decreases: string[] = [];
  for (const file of [...files].sort()) {
    const before = recorded[file] ?? 0;
    const diagnostics = byFile.get(file) ?? [];
    const current = diagnostics.length;
    if (before && current) tightened[file] = Math.min(before, current);
    if (current > before) {
      // 基线只有数量，不能按顺序跳过旧诊断，否则可能漏掉插在文件开头的新错误。
      increases.push(`${file}: ${before} → ${current}`, format(diagnostics));
    } else if (current < before) {
      decreases.push(`${file}: ${before} → ${current}`);
    }
  }

  const lines: string[] = [];
  if (increases.length) {
    lines.push('noImplicitAny 计数高于基线，请修复以下文件中的新增错误。--write 不会调高计数。', ...increases);
  }
  const stale = decreases.length > 0 || (baseline.noImplicitAny !== undefined && !Object.keys(recorded).length);
  if (stale) {
    if (write) {
      if (Object.keys(tightened).length) baseline.noImplicitAny = tightened;
      else delete baseline.noImplicitAny;
      writeFileAtomic(path, JSON.stringify(baseline, null, 2) + '\n');
      lines.push(`已收紧 ${BASELINE}。`, ...decreases);
    } else {
      lines.push('noImplicitAny 计数已降低或基线已清空，请运行 npm run types:ratchet -- --write 收紧基线。', ...decreases);
    }
  }
  if (!enabled && !byFile.size) {
    lines.push(`noImplicitAny 已清零，请在 ${PROJECT} 中打开 noImplicitAny 并确认基线已移除该选项。`);
  }
  return { ok: !increases.length && (!stale || write), output: lines.join('\n') };
}

if (import.meta.main) {
  const args = process.argv.slice(2);
  if (args.length > 1 || (args.length && args[0] !== '--write')) {
    console.error('用法：npm run typecheck:server [-- --write]');
    process.exitCode = 2;
  } else {
    const report = runTypeRatchet({
      root: resolve(import.meta.dirname, '../..'),
      write: args[0] === '--write',
      pretty: Boolean(process.stdout.isTTY),
    });
    if (report.output) (report.ok ? console.log : console.error)(report.output);
    process.exitCode = report.ok ? 0 : 1;
  }
}
