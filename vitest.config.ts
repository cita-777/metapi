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
    globalSetup: './test/setup/hermeticRoot.ts',
    setupFiles: ['./test/setup/hermetic.ts'],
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
      // 在隔离脚本执行前注入合成值，保证空白环境也能检出漏删。
      OPENAI_HERMETIC_SENTINEL: 'synthetic',
      DB_URL: ':memory:',
      METAPI_RELEASE_ROOT: 'synthetic-release',
      UPDATE_CENTER_RUNTIME_DIR: 'synthetic-runtime',
      NODE_ENV: process.env.NODE_ENV && process.env.NODE_ENV !== 'production' ? process.env.NODE_ENV : 'test',
    },
  },
});
