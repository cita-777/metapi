import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { defineConfig, loadEnv, normalizePath, type Plugin } from 'vite';
import webConfig from './src/web/v2g/vite.config';
import { resolveDevProxyTarget } from './src/web/devProxyTarget';
import { version } from './package.json';
import { resolveWebRelease, webVersionMetaName } from './scripts/release/web-release.mjs';

const projectRoot = fileURLToPath(new URL('.', import.meta.url));

// 从当前安装的 MSW 读取配套 Worker，不写入正式构建的 public 目录。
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
  // 演示模式用 MSW 返回合成数据，不连接后端，输出到独立目录。
  const demo = mode === 'demo';
  const root = resolve(projectRoot, release.root);
  const demoRoot = normalizePath(resolve(root, 'src/demo')) + '/';
  const serverRoot = normalizePath(resolve(projectRoot, 'src/server')) + '/';
  const legacyRoot = normalizePath(resolve(projectRoot, 'src/web/pages')) + '/';
  const env = loadEnv(mode, projectRoot, '');
  const proxyTarget = demo ? null : resolveDevProxyTarget(env);
  console.log(proxyTarget ? `[vite] dev proxy target: ${proxyTarget}` : '[vite] demo mode: API requests are served by MSW');

  const frontendPort = Number.parseInt(env.FRONTEND_PORT || env.VITE_FRONTEND_PORT || '', 10);
  // 演示站点使用独立端口，避免与正式管理端共用同源的登录状态和 Service Worker。
  const resolvedFrontendPort = demo ? 5174 : Number.isFinite(frontendPort) && frontendPort > 0 ? frontendPort : 5173;
  const frontendHost = (env.VITE_DEV_HOST || '127.0.0.1').trim() || '127.0.0.1';

  return {
    root,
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
          // 检查实际输出的异步分块。@trpc/client 会复用 tRPC 自带的协议工具。
          for (const output of Object.values(bundle)) {
            if (output.type !== 'chunk') continue;
            for (const id of output.moduleIds) {
              const path = normalizePath(id);
              if (path.startsWith(serverRoot)
                || /\/node_modules\/(?:fastify|@fastify|effect|@effect|drizzle-orm|better-sqlite3|mysql2|pg)\//.test(path)) {
                this.error('Server module in web build: ' + id);
              }
              if (path.startsWith(legacyRoot)) this.error('Legacy page in web build: ' + id);
              if (!demo && (path.startsWith(demoRoot) || path.includes('/node_modules/msw/'))) {
                this.error('Demo module in production build: ' + id);
              }
            }
          }
        },
      },
    ],
    resolve: webConfig.resolve,
    optimizeDeps: {
      entries: ['index.html'],
      include: [
        'motion/react',
        '@animate-ui/react/provider',
        '@visx/scale',
        '@visx/curve',
        '@visx/shape',
      ],
    },
    build: {
      outDir: fileURLToPath(new URL(demo ? './dist/web-demo' : './dist/web', import.meta.url)),
      emptyOutDir: true,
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
