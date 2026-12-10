# 管理前端的发行版本选择

## 1. 适用范围

两个发行系列共用 `src/server` 及数据库迁移。修改 Web 入口、依赖、静态文件输出、打包或版本校验时，按两个主版本分别验证。

## 2. 入口

`scripts/release/web-release.mjs` 中的 `resolveWebRelease(packageVersion)` 解析根产品版本。Vite 开发服务与 `npm run build:web` 使用同一解析结果。`validateRelease(tag, packageVersion)` 在发布前核对完整 tag。

## 3. 构建合同

| 根包主版本 | HTML 源入口 | Fastify 提供的构建产物 |
| --- | --- | --- |
| 1 | `src/web/index.html` | `dist/web/index.html` |
| 2 | `src/web/v2g/index.html` | `dist/web/index.html` |

每个包从 `/` 提供选定的管理端。两边均消费同一服务端的管理 API。Vite 检查产物的模块来源，原版样式入口用 `@source not "./v2g";` 从 Tailwind 工具类扫描中排除 V2g。完整发行版本写入构建后的 HTML `meta[name="metapi-release-version"]`；服务端包与桌面包可据此核对实际收录的前端。

## 4. 版本校验

- 正式 tag 必须等于 `v` 加根 `package.json.version`。`X.Y.Z-dev.N` 通过同样的主版本映射选择前端。
- 解析器拒绝不符合项目发行格式的包版本；没有对应界面的主版本在构建前报错。
- standalone 打包校验指定的版本、包版本以及实际收录的 HTML。构建 1.x 后仅将归档重命名为 2.x 会留下不一致的版本信息。

## 5. 验收样例

在隔离目录分别设置 `1.4.0` 与 `2.0.0` 构建。核对 `/sites` 与对应首页来自同一入口，登录、刷新与管理读写成功。顺序构建 `1.4.0 → 2.0.0-dev.1 → 1.4.0` 时核对旧入口脚本已从 `dist/web` 清理。版本举例用于本地验收。

## 6. 回归位置

`scripts/dev/v2-web-build.test.ts` 覆盖 Vite 的版本选择。`scripts/release/release-metadata.test.ts` 校验版本、渠道和人工镜像标签；`scripts/release/build-server-bundle.test.ts` 覆盖服务器打包边界。最终制品还需回读 Docker 的活动运行包、standalone 归档及 Electron 包的实际页面资源。

## 7. 避免版本误判

分支名和自定义 Docker 标签可用于描述一次构建，但不是管理界面的版本来源。Docker 使用持久化 runtime 时，验收需读取活动 release 的 HTML 与 HTTP 实际返回的模块。仅检查镜像标签或 `/healthz` 的版本字段，无法判断浏览器加载了哪套页面。
