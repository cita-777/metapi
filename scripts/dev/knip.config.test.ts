import { describe, expect, it } from 'vitest';
import { extractVueScripts } from './vueScriptExtractor.js';

describe('extractVueScripts', () => {
  it('parses generic attributes containing > without leaking attribute fragments', () => {
    const sfc = [
      '<script lang="ts">',
      'export interface DemoProps { id: string }',
      '</script>',
      '<script setup lang="ts" generic="T extends Record<string, unknown>">',
      'import { ref } from "vue";',
      'const value = ref<T | null>(null);',
      '</script>',
      '<template><div>{{ value }}</div></template>',
    ].join('\n');

    const extracted = extractVueScripts(sfc);
    expect(extracted).toContain('export interface DemoProps { id: string }');
    expect(extracted).toContain('const value = ref<T | null>(null);');
    expect(extracted).not.toContain('">');
    expect(extracted).not.toContain('generic=');
  });
});
