import ts from 'typescript';

export const escapeKinds = ['any', '@ts-ignore', '@ts-expect-error', 'eslint-disable'] as const;
export type EscapeKind = typeof escapeKinds[number];
export type EscapeLines = Partial<Record<EscapeKind, number[]>>;

export function findEscapeHatches(source: string, parse: () => ts.SourceFile): EscapeLines {
  const lines: EscapeLines = {};
  const hasComments = /@ts-(?:ignore|expect-error)|eslint-disable/.test(source);
  if (!hasComments && !/\bany\b/.test(source)) return lines;
  const ast = parse();
  function record(kind: EscapeKind, pos: number) {
    (lines[kind] ??= []).push(ast.getLineAndCharacterOfPosition(pos).line + 1);
  }
  const seen = new Set<number>();
  function comment(pos: number, end: number) {
    if (seen.has(pos)) return;
    seen.add(pos);
    const markers = /@ts-ignore\b|@ts-expect-error\b|\beslint-disable(?:-next-line|-line)?\b/g;
    for (const match of source.slice(pos, end).matchAll(markers)) {
      const kind = match[0].startsWith('eslint-disable') ? 'eslint-disable' : match[0] as EscapeKind;
      record(kind, pos + match.index);
    }
  }
  function visit(node: ts.Node) {
    if (node.kind === ts.SyntaxKind.AnyKeyword) record('any', node.getStart(ast));
    if (!hasComments) {
      ts.forEachChild(node, visit);
    } else if (ts.isToken(node)) {
      // 只看词法单元之间的注释；保留解析器对模板、正则和 JSX 文本的判断。
      if (!ts.isJsxText(node)) {
        ts.forEachTrailingCommentRange(source, node.pos, comment);
        ts.forEachLeadingCommentRange(source, node.pos, comment);
      }
    } else if (!ts.isJSDoc(node)) {
      for (const child of node.getChildren(ast)) visit(child);
    }
  }
  visit(ast);
  return lines;
}
