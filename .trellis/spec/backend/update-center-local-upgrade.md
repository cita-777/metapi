# 更新中心

用户在管理端点一下就能升级服务器，不需要 Docker Socket、特权容器或外部脚本。代价是应用要自己替换自己的代码，所以这里的约束都围绕一个目标：**任何一步失败，用户都还能用上原来的版本和数据**。

只适用于 Docker 和 Compose 里的服务器安装包。桌面端由 Electron 自己更新。不恢复 K3s、Helm、Kubectl 和 Deploy Helper 路径，也不接受用户填写的下载源。

## 谁负责什么

| 部分 | 职责 |
| --- | --- |
| [路由](../../../src/server/routes/api/updateCenter.ts) | 解析请求、授权、返回结果，不碰文件和网络 |
| [updateCenterLocalUpdateService.ts](../../../src/server/services/updateCenterLocalUpdateService.ts) | 下载、校验、解包、切换指针 |
| [updateCenterRuntimeStateService.ts](../../../src/server/services/updateCenterRuntimeStateService.ts) | 跨重启的状态 |
| [docker-runner.mjs](../../../scripts/runtime/docker-runner.mjs) | 容器的 PID 1：先迁移，再启动，再确认健康，失败时切回 |
| [update-contract.mjs](../../../scripts/runtime/update-contract.mjs) | 版本格式、排序和数据库兼容规则。服务端、网页、Runner 和发布脚本共用这一份 |

服务端和 Runner 是两个会同时存在的进程，共用 runtime 目录。解析规则必须一致，读改写要持有对应的文件锁，原子改名不能代替互斥。服务端等锁和读写文件用异步接口，不能阻塞事件循环。

## 什么时候允许更新

- 只有声明了持久化的 runtime 目录才开放更新：设置 `UPDATE_CENTER_RUNTIME_PERSISTENT=true`，或在自己挂载的卷里放 `.persistent`。裸镜像用的是匿名卷，重建就会丢，默认关闭。显式写 `false` 优先。
- 平台、架构和 Node 主版本必须匹配。跨 Node 主版本只能拉新镜像，保留 data 和 runtime 卷重建容器。
- 两个渠道只影响能发现哪些版本。从开发版切回更低的正式版是允许的，前提是数据库兼容。界面上的当前渠道显示实际运行的版本，不是保存的偏好。

## 下载和校验

- 只从官方仓库的 GitHub Release 下载，全程 HTTPS，每一跳重定向都核对主机。
- 先验证 `checksums.txt` 的签名来自本仓库对应 tag 的发布工作流，再用它核对归档，最后核对包内 manifest 的版本、架构、Node 主版本和原生模块。
- 归档限制大小和条目数，拒绝绝对路径、上级跳转和各种链接。
- 所有校验在 staging 目录里完成。校验失败时清理 staging，`current` 不变。

## 切换和回滚

- `current` 和 `previous` 是指向 `releases/<版本>` 的相对链接，用同一文件系统内的改名原子替换。解析后的真实路径必须仍在 `releases` 下。
- 切换前先写 `pending.json`。跨重启的结论只从 `pending.json`、`state.json` 和真实指针读取，不能凭“命令执行成功”认定升级完成，健康确认由 Runner 做。
- 每次升级最多自动回滚一次，预算在切回之前就落盘，避免反复重启时来回切换。
- 确认旧进程已经退出后，才启动另一个版本。同一个数据目录任何时候只能有一个服务进程。确认不了就停下，保留现场。
- 用户回滚之后，用同一个镜像重启或重建仍然运行回滚后的版本。镜像内置的版本只有同时高于 `current` 和 `previous` 时才接管。
- 异步的版本检查只能更新自己负责的字段，不能把早先读到的整份状态写回去，否则会覆盖正在进行的升级。

## 数据库兼容

安装包记录结构指纹和每个迁移的 SQL 哈希。两个版本的迁移序列完全相同才能双向切换；向前升级要求旧序列是新序列的精确前缀。

- Runner 在执行迁移**之前**就把目标契约记为高水位。迁移失败也不清除，因为数据库可能已经改了一半，这时旧版本不能再启动。
- 手动安装、手动回滚、自动回滚和镜像内置版本使用同一条兼容规则。
- 管理端切换数据库时，同样要在打开目标库和执行 DDL 之前检查并记录契约。
- 不提供数据库自动恢复。降级要把数据库、data 和 runtime 作为同一时刻的一组备份一起恢复。只恢复其中一样，或手动删掉高水位，都不是可用的办法。

## 容易踩的坑

- 服务端入口打包后，源码的目录层级不存在了。迁移和生成的 SQL 从 `METAPI_RELEASE_ROOT` 解析。
- `scripts/runtime/` 下的模块会被 Docker、服务器安装包和桌面端同时携带。编译通过不代表安装包能启动。
- 原生模块在和生产镜像相同的基础环境里编译，否则 glibc 版本对不上。
- 状态里的 `lastError` 也用于检查更新和环境诊断，不能据此判断存在升级任务；`healthy` 也不能推出“刚完成一次升级”。
- 升级会让进度流断开。前端根据持久化状态继续轮询。
