# 🔐 OAuth 管理

本文档介绍 Metapi 里的「OAuth 管理」页面，适合需要直接授权 provider 账号的场景。

在浏览器中授权 provider 账号后，Metapi 会保存连接，供后续刷新和重绑。凭证选择见[和普通站点 / API Key 的区别](#和普通站点-api-key-的区别)。

---

## 入口在哪里

2.x 在「接入管理」下打开「OAuth 管理」，1.x 在「控制台」下打开「OAuth 管理」。

---

## 当前支持的 provider

| Provider | 对应平台 | 自动创建的站点名 | 使用说明 |
|------|------|------|------|
| Codex | `codex` | `ChatGPT Codex OAuth` | 直接用 Codex 账号授权 |
| Claude | `claude` | `Anthropic Claude OAuth` | 第三方应用请使用 API Key 或受支持的云服务 |
| Antigravity | `antigravity` | `Google Antigravity OAuth` | 凭据的使用范围受 Google 附加条款约束 |

页面列出的是 Metapi 中的连接类型。使用前请核对提供方对账号和使用场景的授权范围。

- **Claude**　[Anthropic 的 OAuth 使用规则](https://code.claude.com/docs/en/legal-and-compliance)不允许第三方产品提供 Claude.ai 登录、使用个人订阅凭据代用户转发请求，或收集、保存、中转 Claude.ai 凭据和会话令牌。接入模型时，请使用 Claude Console 签发的 API Key 或 Anthropic 支持的云服务。
- **Antigravity**　[Google Antigravity 附加条款第 6 项](https://antigravity.google/terms/)禁止在官方运行时之外的第三方软件中直接使用 Antigravity 权益或凭据，也禁止将其运行时改作外部智能体或推理后端的模型代理，或在多人间共享、汇集、转售个人权益。通过 Gemini for business 或 Google Cloud Platform 使用时，请核对管理员接受或签署的适用条款。

## 授权前的准备

### 1. 确保 Metapi 能访问 provider 的 OAuth 端点

如果你的部署环境访问外网受限，可以：

- 先配置全局 `SYSTEM_PROXY_URL`
- 或在 OAuth 启动 / 重绑时使用单次代理参数

相关环境变量见 [配置说明](/configuration) 里的「OAuth 与 Provider 登录」一节。

### 2. 远程部署要提前考虑回调方式

OAuth 默认使用 Metapi 本机上的 loopback 回调地址，例如本机 `127.0.0.1` 端口。

如果你的 Metapi 跑在远程服务器上，而浏览器跑在本地电脑上，常见做法有两个：

1. **SSH 隧道**：按页面给出的命令，把回调端口转发到远端
2. **手动回填 callback URL**：如果浏览器已经完成授权，但自动回调没打通，可把最终回调地址手动贴回管理页

---

## 标准流程

### 步骤 1：打开 OAuth 管理

进入左侧菜单「OAuth 管理」，等待页面加载 provider 列表和已有连接。

### 步骤 2：点击要连接的 provider

点「开始 OAuth 授权」，再点「打开授权页面」。远程访问时也可以按页面提示建立 SSH 隧道。

### 步骤 3：在 provider 页面完成授权

保持连接表单打开。管理端通过鉴权订阅接收授权结果，断线时会核对会话状态。浏览器回调页只显示授权是否完成。若提示需要确认身份变更，回到表单核实后保存。

### 步骤 4：必要时手动回填 callback URL

如果弹窗里已经能看到类似 `...?code=...&state=...` 的回调地址，自动回调没有送达，且 Metapi 仍在等待本次授权：

1. 复制浏览器最终回调 URL
2. 回到「OAuth 管理」
3. 粘贴到手动回填区域提交

### 步骤 5：确认订阅账号

完成授权后保存连接，在「OAuth 管理」确认账号、状态和模型。普通站点的连接表单只显示该站可用的凭据。用第三方账号登录中转站后台后，仍需该中转站签发的凭据。

---

## 和普通站点 / API Key 的区别

| 方式 | 入口 | 适合什么 | 典型例子 |
|------|------|------|------|
| 普通站点 + Session | 站点与连接（2.x）或连接管理（1.x） | 有后台面板，需要签到、余额、账号令牌管理 | New API（含 AnyRouter）、Sub2API |
| 普通站点 + API Key | 站点与连接（2.x）或站点管理中的「添加 Key」（1.x） | 只关心代理调用和模型列表 | OpenAI-compatible、Claude-compatible、CPA |
| OAuth 连接 | OAuth 管理 | 在提供方允许的范围内授权、刷新、重绑 | 见[各提供方的使用说明](#当前支持的-provider) |

面板与兼容接口的配置步骤见[上游接入](/upstream-integration)。

---

## 自动生成的站点有什么用

Metapi 按提供方登记的平台和地址创建或复用宿主站点，用于路由、刷新和重绑。V2g 在「OAuth 管理」展示订阅账号。Claude 官方站点也能添加普通 API Key，两种连接各自在对应页面管理。共享站点在普通页只允许管理单条连接，以免整站操作影响订阅账号。

如果授权站点之前被停用，可在「OAuth 管理」中重新启用，即使该站点暂时没有订阅账号。此操作会让站点上原本启用的连接恢复可用，包括共享站点上的普通连接。已停用的账号会保持停用，需要时请逐个启用。

要保留 Codex 和 Antigravity 客户端的原始请求，在「OAuth 管理」中打开「原文转发」并选择站点。默认关闭。账号或项目不匹配时仍会重建请求，详见[同协议时保留原始内容](/upstream-integration#同协议时保留原始内容)。

---

## 管理 API 里怎么自动化

如果你想脚本化处理 OAuth，可以用这些接口：

| 接口 | 作用 |
|------|------|
| `GET /api/oauth/providers` | 查看可用提供方 |
| `POST /api/oauth/providers/{provider}/sessions` | 开始授权 |
| `GET /api/oauth/sessions/{sessionId}` | 按非机密会话 ID 核对结果 |
| `POST /api/oauth/sessions/{sessionId}/callbacks` | 手动回填完整回调地址 |
| `GET /api/oauth/connections` | 核对账号身份、状态和代次 |
| `POST /api/oauth/connections/{accountId}/sessions` | 提交预期代次，为同一身份重新授权 |
| `DELETE /api/oauth/connections/{accountId}` | 提交预期代次，删除核实过的连接 |

脚本示例见[管理 API](/management-api)。若授权未完成但已保留换新后的凭据，先在列表核对现有连接的主体和状态，按提示处理，无需重复创建。

---

## 常见问题

### provider 显示“当前不可用”

通常说明回调监听器不可用，或当前 provider 的启动条件不满足。优先检查：

1. 服务是否刚启动但回调监听失败
2. 端口是否被占用
3. 当前环境是否缺少必要的 OAuth 配置

### 浏览器授权成功了，但页面一直停在“等待授权完成”

优先怀疑回调链路没通：

1. 如果是远程服务器，先按页面提示建 SSH 隧道
2. 如果不方便建隧道，直接用手动 callback 回填
3. 如果 provider 页面最终没有 `code` / `state` 参数，说明授权本身还没成功

### Codex 授权失败或服务重启后，如何继续

2.x 的授权会话和恢复提示是临时的。服务重启后，旧回调地址无法继续使用，已经保存的连接仍可在「OAuth 管理」中查看。浏览器自动回调页不显示连接详情，请返回管理端查看结果。

1. 刷新「OAuth 管理」的连接列表，核对提供方、账号和工作区。同一编号的连接可能已换绑，不能只看旧提示里的编号。无法确认身份时，保持原状。
2. 若本次添加的连接仍在「已停用」中，打开它的编辑页。需要使用时，打开「启用连接」并保存。原本就想停用的连接可以继续停用。
3. 保存后检查模型。若列表为空，打开连接的「模型」并点「重新读取」。如果提示凭据失效，在原连接上「重新授权」，无需再添加一个连接。

脚本可用 `GET /api/oauth/connections` 重新读取连接。若会话返回了 `recovery`，请比对 `accountId`、`identityRevision` 和实际账号、工作区。启用操作在管理端的编辑页完成。收到 409 时，请刷新列表并重新核实身份和状态，不要自动重试。

### OAuth 连接需要系统代理吗

有可能需要，尤其是：

- 国内服务器访问 OpenAI / Anthropic / Google OAuth 端点
- 服务器本身不能直连 provider

优先使用：

1. 全局 `SYSTEM_PROXY_URL`
2. OAuth 启动 / 重绑时指定单次代理

---

## 相关文档

- [上游接入](/upstream-integration)
- [管理 API](/management-api)
- [配置说明](/configuration)
- [常见问题 FAQ](/faq)
