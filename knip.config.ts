import type { KnipConfig } from 'knip';
import { extractVueScripts } from './scripts/dev/vueScriptExtractor.js';

export default {
  project: [
    '{src,scripts,test}/**/*.{js,mjs,ts,tsx,mts,css}',
    'src/web/v2g/.storybook/**/*.{ts,tsx}',
    'docs/.vitepress/**/*.{ts,vue,css}',
    '*.config.ts',
  ],
  paths: { '@/*': ['./src/web/v2g/src/*'] },
  // Vue 由 VitePress 间接安装，Knip 不会自动启用 Vue 插件。主题组件均使用内联 script。
  compilers: {
    vue: extractVueScripts,
  },
  // 与同名 .mjs 配对，TypeScript 解析导入时隐式使用这些声明文件。
  ignoreFiles: ['scripts/runtime/{database-state,runtime-state,runtime-state-async,update-contract}.d.mts'],
  // verifyMacArchitecture 调用的 macOS 系统工具，无需 npm 安装。
  ignoreBinaries: ['lipo'],
  // Knip 从 package.json 的 main 映射出 src/desktop/main.ts，从 test:storybook:unit
  // 识别 invariants.checks.ts，并从 release.yml 识别 scripts/runtime/docker-runner.mjs。
  entry: [
    'src/server/{index,db/migrate}.ts',
    'src/web/main.tsx',
    'src/web/v2g/{src/main.tsx,vite.config.ts}',
    // 演示构建通过 __METAPI_DEMO__ 条件分支加载 MSW。
    'src/web/v2g/src/demo/start.ts',
    'docs/.vitepress/{config,theme/index}.ts',
    // Storybook 按文件约定加载故事，Vitest 按 setupFiles 路径加载测量逻辑。
    'src/web/v2g/.storybook/{main,vitest.config,measure}.ts',
    'src/web/v2g/.storybook/{preview,stories/*.stories}.tsx',
    '**/*.test.{ts,tsx,mjs}',
    // CI、集成测试与性能基准直接从命令行启动。
    'test/scripts/{ci,e2e,perf}/*.mjs',
    // npm scripts 由 Knip 自动解析。以下入口由维护者或 electron-builder 直接调用。
    'scripts/brand/generate-heading-fonts.mjs',
    'scripts/dev/generate-upgrade-fixture.ts',
    // prepare 动态导入安装器，Git 直接执行提交钩子。
    'scripts/dev/{install-git-hooks,pre-commit}.mjs',
    'scripts/desktop/{afterPack,afterSign}.mjs',
    // 发布和预览 workflow 直接调用，部分使用内联脚本动态 import。
    'scripts/desktop/{assembleReleaseAssets,smokePackagedBackend,verifyMacArchitecture}.mjs',
    'scripts/release/{highest-stable-tag,smoke-web-release,validate-release,verify-public-assets}.mjs',
    'scripts/preview/{check-preview-worker-config,static-preview-gate}.mjs',
  ],
} satisfies KnipConfig;
