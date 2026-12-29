import { lstatSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, extname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import process from 'node:process';
import ts from 'typescript';
import { classifyDrift, filesByRule, type DriftFinding, type DriftMatch } from './repo-drift-debt.js';
import { checkTestRules } from './repo-drift-test-rules.js';
import { findEscapeHatches, type EscapeLines } from './repo-drift-escape-hatches.js';

type ReportFormat = 'text' | 'markdown';

type DriftReport = {
  root: string;
  generatedAt: string;
  violations: DriftFinding[];
  trackedDebt: DriftFinding[];
};

type RuleSpec = {
  id: string;
  description: string;
  fileFilter: (file: string) => boolean;
  message: string | ((file: string, line: string) => string);
} & (
  | { lineMatch: (line: string, file: string) => boolean }
  | { sourceMatches: (source: string) => Iterable<number> }
);

type RunOptions = {
  root: string;
  writeBaseline: boolean;
};

const SOURCE_EXTENSIONS = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs']);
const SKIP_DIRS = new Set([
  '.git', '.worktrees', 'node_modules', 'dist', 'coverage', 'generated', 'vendor', 'third-party', 'third_party',
]);

type HelperOwnerRule = {
  id: string;
  scope: string;
  owners: Map<string, string>;
  replacements: Map<string, string>;
  namePattern: RegExp;
};

function ownedBy(owner: string, names: string[]): [string, string][] {
  return names.map((name) => [name, owner]);
}

// owners 只能在归属文件里定义；replacements 是已删除的旧名字，任何位置都不能再定义。
function helperOwnerRule(
  id: string,
  scope: string,
  owners: [string, string][],
  replacements: [string, string][],
): HelperOwnerRule {
  const names = [...owners, ...replacements].map(([name]) => name);
  return {
    id,
    scope,
    owners: new Map(owners),
    replacements: new Map(replacements),
    namePattern: new RegExp(`\\b(?:${names.join('|')})\\b`),
  };
}

const HELPER_OWNER_RULES = [
  helperOwnerRule(
    'server-shared-helper-owner',
    'src/server/',
    [
      ...ownedBy('src/server/shared/values.ts', [
        'isRecord', 'isNonNullObject', 'asRecord', 'asTrimmedString', 'asNonEmptyString', 'cloneJsonValue', 'safeJsonStringify', 'parseJsonSafe',
      ]),
      ...ownedBy('src/server/shared/async.ts', ['withTimeout', 'mapWithConcurrency', 'sleep']),
      ...ownedBy('src/server/shared/headers.ts', ['getHeaderValue', 'headerValueToString']),
      ...ownedBy('src/server/db/schemaSql.ts', ['normalizeSchemaErrorMessage', 'isDuplicateColumnError', 'splitMigrationStatements']),
      ['nowIso', 'src/server/shared/dateTime.ts'],
      ['isSiteDisabled', 'src/server/shared/siteStatus.ts'],
      ['isApiKeyConnection', 'src/server/services/accountExtraConfig.ts'],
      ['asFiniteNumber', 'src/server/shared/numbers.ts'],
    ],
    [
      ['cloneJson', 'src/server/shared/values.ts'],
      ['isExactModelPattern', 'src/shared/tokenRoutePatterns.js'],
    ],
  ),
  helperOwnerRule(
    'web-shared-helper-owner',
    'src/web/',
    [
      ...ownedBy('src/web/valueHelpers.ts', ['isObject', 'isRecord', 'asTrimmedString', 'escapeHtml']),
      ...ownedBy('src/web/browser.ts', ['resolveStorage', 'copyToClipboard']),
      ...ownedBy('src/web/dateTime.ts', ['pad2', 'formatDateTimeInputValue']),
      ...ownedBy('src/web/numberFormat.ts', ['toFiniteNumber', 'toPositiveInteger', 'parseNumberInput']),
    ],
    [
      ...ownedBy('src/web/numberFormat.ts', ['toSafeNumber', 'safeNumber']),
      ['isExactModelPattern', 'src/shared/tokenRoutePatterns.js'],
      ['normalizeRouteMode', 'src/shared/tokenRouteContract.js'],
    ],
  ),
];

function isFunctionInitializer(initializer?: ts.Expression): boolean {
  if (!initializer) return false;
  while (ts.isParenthesizedExpression(initializer) || ts.isAsExpression(initializer) || ts.isSatisfiesExpression(initializer)) {
    initializer = initializer.expression;
  }
  return ts.isFunctionExpression(initializer) || ts.isArrowFunction(initializer);
}

function checkHelperDefinitions(rule: HelperOwnerRule, ast: ts.SourceFile): DriftMatch[] {
  const { id, owners, replacements } = rule;
  const { fileName: file, text: source } = ast;
  const findings: DriftMatch[] = [];
  function visit(node: ts.Node): void {
    if (
      ((ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node)) && node.body)
      || ((ts.isVariableDeclaration(node) || ts.isPropertyAssignment(node) || ts.isPropertyDeclaration(node))
        && isFunctionInitializer(node.initializer))
    ) {
      const identifier = node.name;
      if (identifier && (ts.isIdentifier(identifier) || ts.isPrivateIdentifier(identifier) || ts.isStringLiteral(identifier))) {
        const name = ts.isPrivateIdentifier(identifier) ? identifier.text.slice(1) : identifier.text;
        const owner = replacements.get(name) ?? owners.get(name);
        if (owner && (owner !== file || replacements.has(name))) {
          const start = node.getStart(ast);
          const { line } = ast.getLineAndCharacterOfPosition(start);
          const newline = source.indexOf('\n', start);
          findings.push({
            ruleId: id,
            file,
            line: line + 1,
            message: `请使用 ${owner} 中的共享实现`,
            excerpt: source.slice(start, newline < 0 ? node.end : newline).trim(),
          });
        }
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(ast);
  return findings;
}

function checkEventInserts(ast: ts.SourceFile): DriftMatch[] {
  const findings: DriftMatch[] = [];
  function visit(node: ts.Node): void {
    ts.forEachChild(node, visit);
    if (!ts.isCallExpression(node) || !ts.isPropertyAccessExpression(node.expression)
      || node.expression.name.text !== 'insert') return;
    const [table] = node.arguments;
    if (!table || (ts.isPropertyAccessExpression(table) ? table.name.text : table.getText(ast)) !== 'events') return;

    const values = node.parent;
    const row = ts.isPropertyAccessExpression(values) && values.name.text === 'values'
      && ts.isCallExpression(values.parent) ? values.parent.arguments[0] : undefined;
    const hasTimestamp = row && ts.isObjectLiteralExpression(row) && row.properties.some((field) => {
      if (ts.isShorthandPropertyAssignment(field)) return field.name.text === 'createdAt';
      return ts.isPropertyAssignment(field) && (ts.isIdentifier(field.name) || ts.isStringLiteral(field.name))
        && field.name.text === 'createdAt' && !['null', 'undefined', "''", '""'].includes(field.initializer.getText(ast));
    });
    if (!hasTimestamp) {
      findings.push({
        ruleId: 'event-created-at', file: ast.fileName,
        line: ast.getLineAndCharacterOfPosition(node.getStart(ast)).line + 1,
        message: '写入事件时请在 values 中显式传入 createdAt', excerpt: node.getText(ast),
      });
    }
  }
  visit(ast);
  return findings;
}

function normalizeRelativePath(root: string, fullPath: string): string {
  return relative(root, fullPath).replaceAll('\\', '/');
}

function walkFiles(root: string, currentDir = root): string[] {
  const entries = readdirSync(currentDir).sort((left, right) => left.localeCompare(right, 'en'));
  const files: string[] = [];

  for (const entry of entries) {
    if (SKIP_DIRS.has(entry)) continue;

    const fullPath = resolve(currentDir, entry);
    const stat = lstatSync(fullPath);
    if (stat.isSymbolicLink()) {
      continue;
    }
    if (stat.isDirectory()) {
      files.push(...walkFiles(root, fullPath));
      continue;
    }

    const extension = extname(entry);
    if (SOURCE_EXTENSIONS.has(extension) || extension === '.css') {
      files.push(fullPath);
    }
  }

  return files;
}

function isNonTestSource(file: string): boolean {
  return !/\.(?:test|spec)\.[^.\/]+$/.test(file);
}

function isTopLevelPageFile(file: string): boolean {
  return /^src\/web\/v2g\/src\/pages\/[^/]+\.(ts|tsx|js|jsx)$/.test(file)
    && isNonTestSource(file);
}

function isWebPresentationSource(file: string): boolean {
  return file.startsWith('src/web/') && /\.(?:tsx?|css)$/.test(file) && isNonTestSource(file);
}

function patternMatches(pattern: RegExp, include?: (match: RegExpMatchArray) => boolean) {
  return function* (source: string) {
    for (const match of source.matchAll(pattern)) {
      if (!include || include(match)) yield match.index;
    }
  };
}

function importsMatching(pattern: RegExp) {
  return function* (source: string) {
    for (const reference of ts.preProcessFile(source, true, true).importedFiles) {
      if (pattern.test(reference.fileName)) yield reference.pos;
    }
  };
}

function createRules(cssTokens: Set<string>, controlVariants: Set<string>): RuleSpec[] {
  return [
    {
      id: 'merged-platform-alias',
      description: '旧平台标识只用于旧规则、数据转换与兼容性介绍',
      fileFilter: (file) => /^src\/(?:server|web)\//.test(file) && isNonTestSource(file)
        && !['src/server/services/payloadRules.ts', 'src/server/services/sitePlatformAliases.ts',
          'src/web/domain/payloadRuleProtocolOptions.ts'].includes(file),
      sourceMatches: patternMatches(/(?<!New API \/ )anyrouter/gi),
      message: '平台判断应使用归一化后的 New API',
    },
    {
      id: 'transformers-route-blind',
      description: 'Transformers must not depend on routes',
      fileFilter: (file) => file.startsWith('src/server/transformers/') && isNonTestSource(file),
      sourceMatches: importsMatching(/(?:^|[/@])routes\//),
      message: 'transformer imports route-layer code',
    },
    {
      id: 'transformers-runtime-import',
      description: 'Transformers must remain independent of provider services and transport',
      fileFilter: (file) => file.startsWith('src/server/transformers/') && isNonTestSource(file),
      sourceMatches: importsMatching(/^(?:fastify(?:\/|$))|(?:^|[/@])(?:services\/(?:oauth(?:\/|$)|tokenRouter(?:\.[cm]?[jt]s)?$)|executors\/runtimeExecutor(?:\.[cm]?[jt]s)?$)/),
      message: 'transformer imports a runtime dependency',
    },
    {
      id: 'server-drizzle-returning',
      description: 'Server inserts must work across database dialects',
      fileFilter: (file) => file.startsWith('src/server/') && isNonTestSource(file),
      sourceMatches: patternMatches(/\.\s*returning\s*\(/g),
      message: 'server code uses the dialect-specific returning() builder',
    },
    {
      id: 'sqlite-insert-id-ownership',
      description: 'Only the database layer may interpret lastInsertRowid',
      fileFilter: (file) => file.startsWith('src/server/') && !file.startsWith('src/server/db/') && isNonTestSource(file),
      sourceMatches: patternMatches(/\blastInsertRowid\b/g),
      message: 'SQLite insert ID escapes the database layer',
    },
    {
      id: 'mock-release-fixture-isolation',
      description: 'Application source must not load the standalone release simulator',
      fileFilter: (file) => file.startsWith('src/') && /\.(?:tsx?|m?js)$/.test(file),
      sourceMatches: patternMatches(/\btest\/fixtures\/mock-release\/[\w./-]+|[/'"`]mock-release-server\b/g),
      message: 'source references the standalone mock release server',
    },
    {
      id: 'source-mojibake',
      description: 'Source and tests must not contain known mojibake markers',
      fileFilter: (file) => file.startsWith('src/') && SOURCE_EXTENSIONS.has(extname(file)),
      sourceMatches: patternMatches(/娴嬮|婵炴垶|浠婂ぉ宸茬粡|鏃犳潈杩涜|閺冪姵娼堟潻/g),
      message: 'source contains a known mojibake marker',
    },
    {
      id: 'web-css-token',
      description: 'CSS variables referenced without a fallback must be defined',
      fileFilter: isWebPresentationSource,
      sourceMatches: patternMatches(/var\(\s*(--[\w-]+)\s*\)/g, (match) => !cssTokens.has(match[1])),
      message: 'CSS variable has no definition or fallback',
    },
    {
      id: 'web-control-variant',
      description: 'Button and badge variants must exist in the shared stylesheet',
      fileFilter: (file) => isWebPresentationSource(file) && file.endsWith('.tsx'),
      sourceMatches: patternMatches(/\b((?:btn|badge)-[a-z][a-z-]*)\b/g, (match) => !controlVariants.has(match[1])),
      message: 'unknown button or badge variant',
    },
    {
      id: 'web-native-select',
      description: 'Product selects must use the shared control',
      fileFilter: (file) => isWebPresentationSource(file) && file.endsWith('.tsx'),
      sourceMatches: patternMatches(/<select\b/g),
      message: 'native select bypasses the shared control',
    },
    {
      id: 'site-configuration-service',
      description: 'The site configuration service owns writes and detection policy',
      fileFilter: (file) => file === 'src/server/routes/api/sites.ts',
      sourceMatches: patternMatches(/\b(?:analyzePrimarySiteUrl|validateCheckinPresetEdit|checkinDetection)\b|\bdb\s*\.\s*(?:transaction\s*\(|(?:insert|update)\s*\(\s*schema\.siteApiEndpoints\b|(?:insert|update|delete)\s*\(\s*schema\.sites\b)/g),
      message: 'site route bypasses configuration policy or persistence',
    },
    {
      id: 'proxy-route-protocol-import',
      description: 'HTTP proxy adapters delegate protocol conversion to surfaces',
      fileFilter: (file) => /^src\/server\/routes\/proxy\/(?:chat|responses|router)\.ts$/.test(file),
      sourceMatches: importsMatching(/(?:^|[/@])transformers\//),
      message: 'HTTP proxy adapter depends directly on protocol conversion',
    },
    {
      id: 'account-login-route-import',
      description: 'The account login workflow must remain independent of route adapters',
      fileFilter: (file) => file === 'src/server/services/accountLoginWorkflow.ts',
      sourceMatches: importsMatching(/(?:^|[/@])routes\//),
      message: 'account login workflow imports a route',
    },
    {
      id: 'update-center-route-io',
      description: 'The local update service owns release archive and network I/O',
      fileFilter: (file) => [
        'src/server/trpc/operations.ts',
        'src/server/trpc/operationServices.ts',
        'src/server/services/updateCenterCommandService.ts',
      ].includes(file),
      sourceMatches: importsMatching(/^(?:(?:node:)?(?:fs|crypto)|tar|undici)(?:\/|$)/),
      message: 'update center command imports a filesystem, archive, hash or network implementation',
    },
    {
      id: 'runtime-lock-nonblocking',
      description: 'Async runtime locking must not block the server event loop',
      fileFilter: (file) => file === 'scripts/runtime/runtime-state-async.mjs',
      sourceMatches: patternMatches(/\b(?:Atomics\s*\.\s*wait|execFileSync)\b/g),
      message: 'async runtime state uses a blocking operation',
    },
    {
      id: 'proxy-route-accounting',
      description: 'Proxy adapters delegate billing, logging and channel bookkeeping',
      fileFilter: (file) => /^src\/server\/routes\/proxy\/(?:completions|embeddings|images|search|videos)\.ts$/.test(file),
      sourceMatches: patternMatches(/\b(?:insertProxyLog|composeProxyLogMessage|resolveProxyLogBilling|estimateProxyCost|recordDownstreamCostUsage|tokenRouter)\b/g),
      message: 'proxy route bypasses shared accounting',
    },
    {
      id: 'route-refresh-workflow',
      description: 'Route adapters and proxy dispatch use the shared model refresh workflow',
      fileFilter: (file) => isNonTestSource(file) && (
        file.startsWith('src/server/routes/') || file.startsWith('src/server/proxy-core/')
        || file === 'src/server/services/checkinScheduler.ts' || file === 'src/server/services/oauth/service.ts'
      ),
      sourceMatches: patternMatches(/\bimport\s*\{[^}]*\b(?:refreshModelsAndRebuildRoutes|rebuildTokenRoutesFromAvailability)\b[^}]*\}\s*from\s*['"][^'"]*\/modelService(?:\.[cm]?[jt]s)?['"]/g),
      message: 'model route refresh bypasses the shared workflow',
    },
    {
      id: 'verification-service-dependencies',
      description: 'Account verification diagnostics are independent of routing and persistence',
      fileFilter: (file) => file === 'src/server/services/accountVerificationDiagnostics.ts',
      sourceMatches: importsMatching(/^fastify(?:\/|$)|(?:^|[/@])(?:db|routes)\//),
      message: 'verification diagnostics import routing or persistence',
    },
    {
      id: 'account-route-network',
      description: 'The account route delegates HTTP probing to the verification service',
      fileFilter: (file) => file === 'src/server/routes/api/accounts.ts',
      sourceMatches: importsMatching(/^undici(?:\/|$)/),
      message: 'account route imports the HTTP transport directly',
    },
    {
      id: 'downstream-profile-registry',
      description: 'Client context dispatches through the profile registry',
      fileFilter: (file) => file === 'src/server/proxy-core/downstreamClientContext.ts',
      sourceMatches: importsMatching(/(?:^|\/)cliProfiles\/[^/]+Profile(?:\.[cm]?[jt]s)?$/),
      message: 'client context imports an individual profile',
    },
    {
      id: 'proxy-surface-body-read',
      description: 'Proxy-core surfaces should use readRuntimeResponseText() for whole-body reads',
      fileFilter: (file) => file.startsWith('src/server/proxy-core/surfaces/')
        && isNonTestSource(file),
      lineMatch: (line) => /\.text\(/.test(line),
      message: 'proxy-core surface reads a full upstream body via .text()',
    },
    {
      id: 'proxy-core-routes-proxy-import',
      description: 'Proxy-core must not import helpers from routes/proxy',
      fileFilter: (file) => file.startsWith('src/server/proxy-core/')
        && isNonTestSource(file),
      lineMatch: (line) => /from\s+['"][^'"]*routes\/proxy\//.test(line),
      message: 'proxy-core imports a helper from routes/proxy',
    },
    {
      id: 'web-page-to-page-import',
      description: 'Top-level route pages should not import other top-level route pages',
      fileFilter: (file) => isTopLevelPageFile(file),
      lineMatch: (line, file) => {
        const match = line.match(/from\s+['"]\.\/([^/'"]+?)(?:\.(?:js|ts|tsx|jsx))?['"]/);
        if (!match) return false;
        const importedPage = match[1];
        const currentPage = file.replace(/^src\/web\/v2g\/src\/pages\//, '').replace(/\.(ts|tsx|js|jsx)$/, '');
        return importedPage !== currentPage;
      },
      message: (file, line) => {
        const match = line.match(/from\s+['"](\.\/[^'"]+)['"]/);
        const imported = match?.[1] ?? 'another page file';
        return `top-level page imports ${imported}`;
      },
    },
  ];
}

function* matchingLines(rule: RuleSpec, source: string, file: string) {
  if ('lineMatch' in rule) {
    for (const [index, text] of source.split('\n').entries()) {
      if (rule.lineMatch(text, file)) yield { lineNumber: index + 1, text };
    }
  } else {
    for (const offset of rule.sourceMatches(source)) {
      const start = source.lastIndexOf('\n', offset - 1) + 1;
      const end = source.indexOf('\n', offset);
      yield {
        lineNumber: source.slice(0, start).split('\n').length,
        text: source.slice(start, end === -1 ? source.length : end),
      };
    }
  }
}

export function runRepoDriftCheck(options: Partial<RunOptions> = {}): DriftReport {
  const root = resolve(options.root ?? process.cwd());
  const matches: DriftMatch[] = [];

  const files = walkFiles(root).map((file) => normalizeRelativePath(root, file));
  const sources = new Map<string, string>();
  function readSource(file: string) {
    let source = sources.get(file);
    if (source === undefined) {
      source = readFileSync(resolve(root, file), 'utf8').replaceAll('\r\n', '\n');
      sources.set(file, source);
    }
    return source;
  }

  const cssTokens = new Set<string>();
  const controlVariants = new Set<string>();
  for (const file of files.filter(isWebPresentationSource)) {
    const source = readSource(file);
    for (const match of source.matchAll(/(--[\w-]+)\s*:/g)) cssTokens.add(match[1]);
    if (file.endsWith('.ts') || file.endsWith('.tsx')) {
      // React style objects and DOM updates can supply chart geometry at render time.
      for (const match of source.matchAll(/["'](--[\w-]+)["']\s*:/g)) cssTokens.add(match[1]);
      for (const match of source.matchAll(/\.setProperty\(\s*["'](--[\w-]+)["']/g)) cssTokens.add(match[1]);
    }
    if (file.endsWith('.css')) {
      for (const match of source.matchAll(/\.((?:btn|badge)-[\w-]+)/g)) controlVariants.add(match[1]);
    }
  }
  const rules = createRules(cssTokens, controlVariants);
  const escapeHatches = new Map<string, EscapeLines>();
  for (const file of files) {
    if (!SOURCE_EXTENSIONS.has(extname(file))) continue;
    let parsed: ts.SourceFile | undefined;
    const ast = () => parsed ??= ts.createSourceFile(file, readSource(file), ts.ScriptTarget.Latest, true);
    if (/^(?:src|scripts|test)\//.test(file)) {
      escapeHatches.set(file, findEscapeHatches(readSource(file), ast));
    }
    if (!isNonTestSource(file)) matches.push(...checkTestRules(ast()));
    if (file.startsWith('src/server/') && isNonTestSource(file) && readSource(file).includes('events')) {
      matches.push(...checkEventInserts(ast()));
    }
    for (const rule of HELPER_OWNER_RULES) {
      if (file.startsWith(rule.scope) && rule.namePattern.test(readSource(file))) {
        matches.push(...checkHelperDefinitions(rule, ast()));
      }
    }
  }

  for (const rule of rules) {
    for (const file of files) {
      if (!rule.fileFilter(file)) continue;

      for (const { lineNumber, text } of matchingLines(rule, readSource(file), file)) {
        matches.push({
          ruleId: rule.id,
          file,
          line: lineNumber,
          message: typeof rule.message === 'function' ? rule.message(file, text) : rule.message,
          excerpt: text.trim(),
        });
      }
    }
  }

  return {
    root, generatedAt: new Date().toISOString(),
    ...classifyDrift(root, matches, escapeHatches, options.writeBaseline ?? false),
  };
}

function formatFindingText(finding: DriftFinding): string {
  return `- [${finding.ruleId}] ${finding.file}:${finding.line} ${finding.message}\n  ${finding.excerpt}`;
}

function formatFindingMarkdownRow(finding: DriftFinding): string {
  const escapedMessage = finding.message.replaceAll('|', '\\|');
  const escapedExcerpt = finding.excerpt.replaceAll('|', '\\|');
  return `| \`${finding.ruleId}\` | \`${finding.file}:${finding.line}\` | ${escapedMessage} | \`${escapedExcerpt}\` |`;
}

export function formatRepoDriftReport(report: DriftReport, format: ReportFormat = 'text'): string {
  const summary = [...filesByRule(report.trackedDebt)].map(([id, files]) => `${id}: ${files.size}`).sort().join(', ');
  const debtFiles = `Tracked files by rule: ${summary || 'none'}`;
  if (format === 'markdown') {
    const lines: string[] = [
      '# Repo Drift Report',
      '',
      `- Root: \`${report.root}\``,
      `- Generated at: \`${report.generatedAt}\``,
      `- Violations: **${report.violations.length}**`,
      `- Tracked debt: **${report.trackedDebt.length}**`,
      `- ${debtFiles}`,
      '',
    ];

    if (report.violations.length > 0) {
      lines.push('## Violations', '', '| Rule | Location | Message | Excerpt |', '| --- | --- | --- | --- |');
      for (const finding of report.violations) {
        lines.push(formatFindingMarkdownRow(finding));
      }
      lines.push('');
    } else {
      lines.push('## Violations', '', 'No new violations found.', '');
    }

    if (report.trackedDebt.length > 0) {
      lines.push('## Tracked Debt', '', '| Rule | Location | Message | Excerpt |', '| --- | --- | --- | --- |');
      for (const finding of report.trackedDebt) {
        lines.push(formatFindingMarkdownRow(finding));
      }
      lines.push('');
    } else {
      lines.push('## Tracked Debt', '', 'No tracked debt entries were observed.', '');
    }

    return lines.join('\n');
  }

  const lines: string[] = [
    `Repo drift report for ${report.root}`,
    `Generated at ${report.generatedAt}`,
    debtFiles,
    '',
    `Violations: ${report.violations.length}`,
  ];

  if (report.violations.length > 0) {
    lines.push(...report.violations.map(formatFindingText));
  } else {
    lines.push('- none');
  }

  lines.push('', `Tracked debt: ${report.trackedDebt.length}`);
  if (report.trackedDebt.length > 0) {
    lines.push(...report.trackedDebt.map(formatFindingText));
  } else {
    lines.push('- none');
  }

  return lines.join('\n');
}

type CliOptions = {
  writeBaseline: boolean;
  format: ReportFormat;
  output?: string;
  reportOnly: boolean;
  root?: string;
};

function parseCliOptions(argv: string[]): CliOptions {
  const options: CliOptions = {
    writeBaseline: false,
    format: 'text',
    reportOnly: false,
  };

  const readRequiredValue = (flag: string, index: number): string => {
    const value = argv[index + 1];
    if (!value || value.startsWith('--')) {
      throw new Error(`${flag} requires a value`);
    }
    return value;
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--write-baseline') {
      options.writeBaseline = true;
      continue;
    }
    if (arg === '--format') {
      const value = readRequiredValue(arg, index);
      if (value !== 'text' && value !== 'markdown') {
        throw new Error(`--format must be one of: text, markdown`);
      }
      options.format = value;
      index += 1;
      continue;
    }
    if (arg === '--output') {
      options.output = readRequiredValue(arg, index);
      index += 1;
      continue;
    }
    if (arg === '--report-only') {
      options.reportOnly = true;
      continue;
    }
    if (arg === '--root') {
      options.root = readRequiredValue(arg, index);
      index += 1;
    }
  }

  return options;
}

function maybeWriteReport(outputPath: string | undefined, contents: string): void {
  if (!outputPath) return;
  const resolved = resolve(outputPath);
  mkdirSync(dirname(resolved), { recursive: true });
  writeFileSync(resolved, contents);
}

const isMainModule = (() => {
  try {
    return process.argv[1] != null && fileURLToPath(import.meta.url) === resolve(process.argv[1]);
  } catch {
    return false;
  }
})();

if (isMainModule) {
  try {
    const options = parseCliOptions(process.argv.slice(2));
    const report = runRepoDriftCheck({ root: options.root, writeBaseline: options.writeBaseline });
    const contents = formatRepoDriftReport(report, options.format);
    maybeWriteReport(options.output, contents);
    console.log(contents);
    process.exitCode = report.violations.length > 0 && !options.reportOnly ? 1 : 0;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(message);
    process.exit(1);
  }
}
