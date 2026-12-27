# 后端规范

从 [总索引](../index.md) 进入。按改动影响选择通用规则，再核对领域契约。

| 通用规范 | 适用范围 |
| --- | --- |
| [目录结构](directory-structure.md) | Fastify 路由、服务和代理层的职责 |
| [代理编排](proxy-runtime.md) | 请求解压、同协议保留原始请求、通道、端点回退、恢复、响应读取 |
| [协议转换](transformers.md) | 请求契约、Responses 多轮工具调用、归一化响应与依赖限制 |
| [错误处理](error-handling.md) | 超时、流中断、重试和健康分类 |
| [日志与计费](logging-guidelines.md) | 单次尝试、终止原因、用量与估价 |
| [平台接入](platform-integration.md) | 平台别名、探测顺序、能力与模型发现 |
| [数据库变更](database-guidelines.md) | 迁移历史、多方言契约、兼容逻辑 |
| [质量门](quality-guidelines.md) | 测试层级、类型检查、架构守卫 |

## 领域契约

- [账户与路由](account-routing-contracts.md) 适用于账户维护、覆盖刷新与路由。
- [更新中心本地升级](update-center-local-upgrade.md) 适用于更新流程、运行包与数据库兼容性。
- [URL 规范化](url-normalization.md) 适用于地址解析与规范化边界。
