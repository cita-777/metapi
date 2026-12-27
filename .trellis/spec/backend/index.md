# 后端

从改动落在哪个领域找对应的说明。代码分层见根目录 [AGENTS.md](../../../AGENTS.md#代码在哪里)。

| 说明 | 什么时候读 |
| --- | --- |
| [协议转换](transformers.md) | 改请求或响应的转换、流式输出、工具调用、Gemini |
| [代理编排](proxy-runtime.md) | 改重试、端点回退、模型列表、请求解压、请求头 |
| [日志与计费](logging-guidelines.md) | 改用量、费用、补查、代理日志、协议观测 |
| [平台接入](platform-integration.md) | 增减平台，改模型发现、定价、上游 Key |
| [账号与路由](account-routing-contracts.md) | 改凭据、身份、令牌同步、签到、选路 |
| [数据库](database-guidelines.md) | 改方言相关的读写、统计投影、历史清理 |
| [更新中心](update-center-local-upgrade.md) | 改应用内升级、Runner、安装包 |
| [发版安全](release-upgrade-safety.md) | 发版，或改发布脚本和预检 |

## Pre-Development Checklist

- 读改动所在领域的说明。没有对应的领域就直接看代码。

## Quality Check

- 对照根目录 [AGENTS.md](../../../AGENTS.md#改到所有受影响的地方) 检查是否漏了协议、方言或管理端。
- 改动是否推翻了上面某条说明？是就改写它，不是就不用动文档。
