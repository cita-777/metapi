import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { defineConfig, loadEnv, normalizePath } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { resolveDevProxyTarget } from './src/web/devProxyTarget';
import { version } from './package.json';
import { resolveWebRelease, webVersionMetaName } from './scripts/release/web-release.mjs';

const projectRoot = fileURLToPath(new URL('.', import.meta.url));

export default defineConfig(({ mode }) => {
  const release = resolveWebRelease(version);
  const isV2 = release.major === 2;
  const inactivePages = normalizePath(resolve(projectRoot, 'src/web', isV2 ? 'pages' : 'v2g')) + '/';
  const env = loadEnv(mode, projectRoot, '');
  const proxyTarget = resolveDevProxyTarget(env);
  console.log(`[vite] dev proxy target: ${proxyTarget}`);

  const frontendPort = Number.parseInt(env.FRONTEND_PORT || env.VITE_FRONTEND_PORT || '', 10);
  const resolvedFrontendPort = Number.isFinite(frontendPort) && frontendPort > 0 ? frontendPort : 5173;
  const frontendHost = (env.VITE_DEV_HOST || '127.0.0.1').trim() || '127.0.0.1';

  return {
    root: resolve(projectRoot, release.root),
    envDir: projectRoot,
    publicDir: fileURLToPath(new URL('./src/web/public', import.meta.url)),
    plugins: [
      react(),
      tailwindcss(),
      {
        name: 'metapi-web-release',
        transformIndexHtml: () => [{ tag: 'meta', attrs: { name: webVersionMetaName, content: version } }],
        generateBundle(_options, bundle) {
          for (const output of Object.values(bundle)) {
            if (output.type !== 'chunk') continue;
            const foreignModule = output.moduleIds.find((id) => normalizePath(id).startsWith(inactivePages));
            if (foreignModule) this.error(`Metapi ${version} includes a module from the other web release: ${foreignModule}`);
          }
        },
      },
    ],
    resolve: {
      alias: isV2 ? { '@': resolve(projectRoot, release.root, 'src') } : undefined,
      dedupe: ['react', 'react-dom'],
    },
    optimizeDeps: {
      entries: ['index.html'],
      include: isV2 ? [
        'motion/react',
        '@animate-ui/react/provider',
        '@visx/scale',
        '@visx/curve',
        '@visx/shape',
      ] : undefined,
    },
    build: {
      outDir: fileURLToPath(new URL('./dist/web', import.meta.url)),
      emptyOutDir: true,
      rollupOptions: isV2 ? undefined : {
        output: {
          // 只把显式匹配的模块打入图表包，避免 React 等共享依赖把它带回首屏。
          onlyExplicitManualChunks: true,
          manualChunks(id) {
            if (id.includes('/@visactor/')) return 'vchart-vendor';
          },
        },
      },
    },
    server: {
      host: frontendHost,
      port: resolvedFrontendPort,
      proxy: {
        '^/healthz$': {
          target: proxyTarget,
          changeOrigin: true,
        },
        '^/api($|/)': {
          target: proxyTarget,
          changeOrigin: true,
        },
        '^/monitor-proxy($|/)': {
          target: proxyTarget,
          changeOrigin: true,
        },
        '^/v1($|/)': {
          target: proxyTarget,
          changeOrigin: true,
        },
      },
    },
  };
});
