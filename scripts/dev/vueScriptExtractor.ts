import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { parse } = require('@vue/compiler-sfc') as {
  parse(source: string): {
    descriptor: {
      script?: { content: string } | null;
      scriptSetup?: { content: string } | null;
    };
  };
};

export function extractVueScripts(source: string): string {
  const { descriptor } = parse(source);
  return [descriptor.script?.content, descriptor.scriptSetup?.content]
    .filter((block): block is string => Boolean(block))
    .join('\n');
}
