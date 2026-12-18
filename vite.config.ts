import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { defineConfig, loadEnv, normalizePath, type Plugin } from 'vite';
import webConfig from './src/web/v2g/vite.config';
import { resolveDevProxyTarget } from './src/web/devProxyTarget';
import { version } from './package.json';
import { demoWebRoot, resolveWebRelease, webVersionMetaName } from './scripts/release/web-release.mjs';

const projectRoot = fileURLToPath(new URL('.', import.meta.url));

// 从当前安装的 MSW 读取配套 Worker，不写入两个正式前端共用的 public 目录。
function demoWorker(): Plugin {
  const fileName = 'mockServiceWorker.js';
  const source = readFileSync(createRequire(import.meta.url).resolve('msw/mockServiceWorker.js'));
  return {
    name: 'metapi-demo-worker',
    configureServer(server) {
      server.middlewares.use('/' + fileName, (_req, res) => {
        res.setHeader('Content-Type', 'text/javascript');
        res.end(source);
      });
    },
    generateBundle() {
      this.emitFile({ type: 'asset', fileName, source });
    },
  };
}

export default defineConfig(({ mode }) => {
  const release = resolveWebRelease(version);
  // 演示模式用 MSW 返回合成数据：固定构建 2.x 管理端，不连接后端，输出到独立目录。
  const demo = mode === 'demo';
  const isV2 = demo || release.major === 2;
  const inactivePages = normalizePath(resolve(projectRoot, 'src/web', isV2 ? 'pages' : 'v2g')) + '/';
  const demoRoot = normalizePath(resolve(projectRoot, demoWebRoot, 'src/demo')) + '/';
  const env = loadEnv(mode, projectRoot, '');
  const proxyTarget = demo ? null : resolveDevProxyTarget(env);
  console.log(proxyTarget ? `[vite] dev proxy target: ${proxyTarget}` : '[vite] demo mode: API requests are served by MSW');

  const frontendPort = Number.parseInt(env.FRONTEND_PORT || env.VITE_FRONTEND_PORT || '', 10);
  // 演示站点使用独立端口，避免与正式管理端共用同源的登录状态和 Service Worker。
  const resolvedFrontendPort = demo ? 5174 : Number.isFinite(frontendPort) && frontendPort > 0 ? frontendPort : 5173;
  const frontendHost = (env.VITE_DEV_HOST || '127.0.0.1').trim() || '127.0.0.1';

  return {
    root: resolve(projectRoot, demo ? demoWebRoot : release.root),
    envDir: projectRoot,
    publicDir: fileURLToPath(new URL('./src/web/public', import.meta.url)),
    define: { __METAPI_DEMO__: JSON.stringify(demo) },
    plugins: [
      ...webConfig.plugins!,
      demo && demoWorker(),
      {
        name: 'metapi-web-release',
        transformIndexHtml: () => [{ tag: 'meta', attrs: { name: webVersionMetaName, content: version } }],
        generateBundle(_options, bundle) {
          for (const output of Object.values(bundle)) {
            if (output.type !== 'chunk') continue;
            if (!demo) {
              const demoModule = output.moduleIds.find((id) => {
                const path = normalizePath(id);
                return path.startsWith(demoRoot) || path.includes('/node_modules/msw/');
              });
              if (demoModule) this.error('Demo module in production build: ' + demoModule);
            }
            const foreignModule = output.moduleIds.find((id) => normalizePath(id).startsWith(inactivePages));
            if (foreignModule) this.error(`Metapi ${version} includes a module from the other web release: ${foreignModule}`);
          }
        },
      },
    ],
    resolve: {
      ...webConfig.resolve,
      alias: isV2 ? webConfig.resolve?.alias : undefined,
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
      outDir: fileURLToPath(new URL(demo ? './dist/web-demo' : './dist/web', import.meta.url)),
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
    ...(demo ? { preview: { host: frontendHost, port: 4174 } } : {}),
    server: {
      host: frontendHost,
      port: resolvedFrontendPort,
      proxy: proxyTarget === null ? undefined : {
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
