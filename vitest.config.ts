import { fileURLToPath } from 'node:url';
import { configDefaults, defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: {
    alias: { '@': fileURLToPath(new URL('./src/web/v2g/src', import.meta.url)) },
    dedupe: ['react', 'react-dom'],
    mainFields: ['module', 'main'],
  },
  environments: {
    ssr: {
      resolve: {
        mainFields: ['module', 'main'],
      },
    },
  },
  test: {
    setupFiles: ['./test/setup/hermetic.ts'],
    // 图表库的 ESM 内部导入省略扩展名，交给 Vite 解析以保持与 Web 构建一致。
    server: {
      deps: {
        inline: ['@visactor/react-vchart', '@visactor/vchart-extension', '@visactor/vchart'],
      },
    },
    exclude: [
      ...configDefaults.exclude,
      '.worktrees/**',
      'dist/**',
      'release/**',
      'release-server/**',
    ],
    // Many of our web tests rely on React's test utilities (act, etc.).
    // If NODE_ENV is accidentally set to "production" in the environment,
    // React switches to the production build where act() is not supported.
    // Force a safe default so local/CI runs are stable.
    env: {
      // 给隔离测试一个确定存在的哨兵，避免开发机本来就没有密钥时空跑通过。
      OPENAI_HERMETIC_SENTINEL: 'synthetic',
      NODE_ENV: process.env.NODE_ENV && process.env.NODE_ENV !== 'production' ? process.env.NODE_ENV : 'test',
    },
  },
});
