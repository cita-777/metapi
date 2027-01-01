import { globSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import ts from 'typescript';

type Finding = { file: string; line: number; message: string };

// 只检查跨层依赖和曾经出过问题的运行时行为。命名、测试写法和组件选择留给评审。
function checkImports(file: string, source: string, report: (pos: number, message: string) => void) {
  const transformer = file.startsWith('src/server/transformers/');
  const core = file.startsWith('src/server/proxy-core/');
  const route = file.startsWith('src/server/routes/proxy/');
  const compression = file === 'src/server/middleware/responseCompression.ts';
  const update = [
    'src/server/trpc/operations.ts',
    'src/server/trpc/operationServices.ts',
    'src/server/services/updateCenterCommandService.ts',
  ].includes(file);
  if (!transformer && !core && !route && !compression && !update && !source.includes('mock-release')) return;
  for (const { fileName: name, pos } of ts.preProcessFile(source, true, true).importedFiles) {
    if (transformer && /^(?:fastify(?:\/|$))|(?:^|[/@])(?:routes\/|services\/(?:oauth(?:\/|$)|tokenRouter(?:\.[cm]?[jt]s)?$)|executors\/runtimeExecutor(?:\.[cm]?[jt]s)?$)/.test(name)) {
      report(pos, '协议转换不能依赖路由、请求分发、鉴权或选路');
    }
    if (core && /(?:^|[/@])routes\/proxy\//.test(name)) {
      report(pos, '代理核心不能反向依赖 HTTP 路由');
    }
    if (compression && /(?:^|[/@])(?:routes|proxy-core)\//.test(name)) {
      report(pos, '响应压缩不能依赖路由或代理核心');
    }
    if (route && /\/(chat|responses|router)\.ts$/.test(file) && /(?:^|[/@])transformers\//.test(name)) {
      report(pos, '代理路由应经由 surface 处理协议转换');
    }
    if (update && /^(?:(?:node:)?(?:fs|crypto)|tar|undici)(?:\/|$)/.test(name)) {
      report(pos, '升级的网络、校验与文件操作由本地升级服务负责');
    }
    if (/(?:^|\/)mock-release(?:-server\.|\/)/.test(name)) {
      report(pos, '应用源码不能依赖发布模拟器');
    }
  }
}

function checkCalls(file: string, source: string, report: (pos: number, message: string) => void) {
  const surface = file.startsWith('src/server/proxy-core/surfaces/');
  const lock = file === 'scripts/runtime/runtime-state-async.mjs';
  const accounting = /^src\/server\/routes\/proxy\/(completions|embeddings|images|search|videos)\.ts$/.test(file);
  const database = file.startsWith('src/server/') && /\b(returning|lastInsertRowid)\b/.test(source);
  const trailingSlashes = String.raw`/\/+$/`;
  if (!surface && !lock && !accounting && !database && !source.includes(trailingSlashes)) return;
  const ast = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  function visit(node: ts.Node) {
    if (ts.isRegularExpressionLiteral(node) && node.text.startsWith(trailingSlashes)) {
      report(node.getStart(), '清理 URL 尾斜杠请用线性扫描的 stripTrailingSlashes');
    }
    if (ts.isIdentifier(node)) {
      if (database && node.text === 'lastInsertRowid' && !file.startsWith('src/server/db/')) {
        report(node.getStart(), '请在数据库层处理 SQLite 的插入 ID');
      }
      if (accounting && /^(insertProxyLog|composeProxyLogMessage|resolveProxyLogBilling|estimateProxyCost|recordDownstreamCostUsage|tokenRouter)$/.test(node.text)) {
        report(node.getStart(), '代理路由应复用统一的计费、日志和通道结算');
      }
    }
    if (ts.isCallExpression(node)) {
      const call = node.expression;
      if (lock && (
        (ts.isIdentifier(call) && call.text === 'execFileSync')
        || (ts.isPropertyAccessExpression(call) && call.name.text === 'wait'
          && ts.isIdentifier(call.expression) && call.expression.text === 'Atomics')
      )) {
        report(call.getStart(), '异步运行锁不能阻塞事件循环');
      }
      if (ts.isPropertyAccessExpression(call)) {
        const method = call.name.text;
        if (database && method === 'returning') report(call.getStart(), 'returning() 不能跨数据库使用');
        if (surface && method === 'text') report(call.getStart(), '使用 readRuntimeResponseText 处理上游解压和中断');
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(ast);
}

export function runRepoDriftCheck(root = process.cwd()): Finding[] {
  const findings: Finding[] = [];
  const files = globSync(['src/**/*.{ts,tsx,mts,cts,js,jsx,mjs,cjs}', 'scripts/runtime/runtime-state-async.mjs'], {
    cwd: root,
    exclude: ['**/*.{test,spec}.*', '**/{node_modules,generated,dist,vendor,third-party,third_party,test-fixtures}/**'],
    withFileTypes: true,
  });
  for (const entry of files) {
    if (!entry.isFile()) continue;
    const path = join(entry.parentPath, entry.name);
    const file = relative(root, path).replaceAll('\\', '/');
    const source = readFileSync(path, 'utf8');
    function report(pos: number, message: string) {
      findings.push({ file, line: source.slice(0, pos).split('\n').length, message });
    }
    checkImports(file, source, report);
    checkCalls(file, source, report);
  }
  return findings;
}

if (import.meta.main) {
  const findings = runRepoDriftCheck();
  for (const finding of findings) console.error(`${finding.file}:${finding.line} ${finding.message}`);
  if (findings.length) process.exitCode = 1;
  else console.log('仓库边界检查通过');
}
