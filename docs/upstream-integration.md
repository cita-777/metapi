# 🔌 上游接入指南

本文档详细说明如何将不同类型的 AI 中转站、官方兼容入口和 OAuth 连接接入 Metapi。

---

## 概述

Metapi 当前支持三类上游接入方式：

1. **中转聚合平台** — New API / AnyRouter / Sub2API / CPA 等
2. **官方 API 端点** — OpenAI / Claude (Anthropic) / Gemini (Google) 直连
3. **官方预设与 OAuth 连接** — Coding Plan / DeepSeek / Kimi / MiniMax / ModelScope / 无限星河等兼容入口，以及提供方允许的账号授权

其中：

- **平台类型** 决定协议适配和管理能力
- **官方预设** 会填入站点地址和平台类型。新建连接时，有的预设读取上游模型列表，有的预填推荐模型

每种接入方式略有不同，本文档按类型分别说明。

---

## 🎯 快速接入流程

### 通用步骤

1. **登录管理后台** — 访问 `http://your-metapi-host:4000`，使用 `AUTH_TOKEN` 登录
2. **打开站点列表** — 2.x 选择「站点与连接」，1.x 选择「站点管理」
3. **添加站点** — 点击「添加站点」按钮
4. **填写站点信息** — 根据站点类型填写对应字段；如果是官方入口，也可以直接选择预设
5. **添加连接** — 2.x 在站点中选择「添加连接」。1.x 在「连接管理」中添加面板账号，或在已有站点上选择「添加 Key」。订阅账号请先核对[提供方的授权范围](./oauth.md#当前支持的-provider)
6. **验证连接** — 检查发现的模型，或在跳过模型列表验证时核对手动填写的模型

### 一句话判断该走哪条路

| 你手上有什么 | 推荐入口 | 推荐方式 |
|------|------|------|
| 有后台面板的聚合站 | 站点与连接（2.x）或站点管理（1.x） | 先加站点，再加账号 / Session |
| 只有 Base URL + API Key 的兼容接口 | 站点与连接（2.x）或站点管理（1.x） | 先加站点，再加 API Key |
| 官方 Coding / API 兼容入口 | 站点与连接（2.x）或站点管理（1.x） | 先核对使用范围，再选择[对应预设](#当前内置预设) |
| Provider 账号 | [OAuth 管理](./oauth.md) | 确认使用方式获准后再授权 |

---

## 📦 中转聚合平台接入

### New API

**适用平台：** New API 及其衍生版本（AnyRouter、VO-API、Super-API、RIX-API、Neo-API 等）

接入 AnyRouter 时选择 **New API**。原有站点和连接无需重新添加。新建 Payload 规则选择 `new-api` 会匹配所有 New API 站点，已保存的 `anyrouter` 规则仍只匹配原来的站点。

如需降级，请同时恢复升级前的数据库、`data` 和 `runtime` 备份。只替换程序版本会让旧版将已转换的站点视为普通 New API 站点，导致原有 `anyrouter` Payload 规则（包括过滤规则）失效。

#### 站点配置

| 字段 | 说明 | 示例 |
|------|------|------|
| **站点名称** | 自定义名称，便于识别 | `我的 New API` |
| **站点 URL** | New API 部署地址（**不含** `/v1` 后缀） | `https://api.example.com` |
| **平台类型** | 选择 `new-api` | - |
| **代理 URL** | （可选）该站点专用代理地址 | `http://proxy.example.com:7890` |
| **使用系统代理** | 是否使用全局 `SYSTEM_PROXY_URL` | 默认关闭 |

#### 账号凭证类型

长期管理站点时，建议选择 **站点级访问令牌**，在站点的安全设置中创建个人访问令牌。新版 New API 的 `nap_` 令牌无需另填用户 ID。根据要使用的功能勾选权限。

| 权限 | 用途 |
|---|---|
| `profile:read` | 验证账号，读取余额、模型和分组 |
| `api_key:read`、`api_key:reveal` | 读取令牌列表和完整 Key |
| `api_key:write` | 在站点创建、删除 API Key |
| `wallet:write` | 在站点开放签到时执行签到 |

账号密码登录取决于站点设置。站点要求加密登录或二次确认时，请在站点完成登录后使用个人访问令牌。部分兼容面板也接受会话 Cookie。仅用于模型调用时选择 **API Key**，填写站点签发的模型调用 Key。

Metapi 会分批读取令牌。找到目标后，按编号向上游提交删除。多次翻页都没有找到目标、列表不完整或无法核对打码值时，Metapi 会保留本地记录，方便核对后重试。只有单次响应覆盖完整清单时，才能直接确认某个令牌已经不存在。

面板明确返回令牌已过期或额度已耗尽时，Metapi 会暂停使用该令牌。原本启用的令牌在后续同步确认恢复可用后会自动启用。用户手动停用的令牌、首次同步就不可用的令牌，以及无法确认状态的令牌都不会自动启用。

---

### Sub2API

**适用平台：** Sub2API 订阅制中转平台

#### 站点配置

| 字段 | 说明 | 示例 |
|------|------|------|
| **站点名称** | 自定义名称 | `Sub2API 订阅站` |
| **站点 URL** | Sub2API 部署地址 | `https://sub2api.example.com` |
| **平台类型** | 选择 `sub2api` | - |

#### 账号凭证

站点允许邮箱密码登录时，添加连接时选择账号密码，填写该站点的邮箱和密码。上游返回 `refresh_token` 时，Metapi 可自动续期。若登录要求 TOTP 动态验证码，使用已登录的浏览器会话绑定。

使用 Session 时，先在浏览器开发者工具中查看该站点的会话字段：

![Sub2API 认证字段示例](./screenshots/sub2api-auth-f12.png)

然后回到 Metapi 账号添加处：

![Sub2API Session 配置](./screenshots/sub2api-session-config.png)

选择 Session 凭证模式，粘贴 `auth_token` 后验证。可选填 `refresh_token` 以启用自动续期，`token_expires_at` 为可选的毫秒时间戳。无需填写用户 ID。

Sub2API 没有统一的原生签到接口，部分站点可通过预设签到。过期或额度耗尽的 Key 不会被选为默认令牌。仅用于代理调用时可直接使用 API Key 模式。若 `GET /v1/models` 为空，确认该账号下已有可用的用户 API Key，Metapi 会尝试用它发现模型。

---

### CLIProxyAPI / CPA

**适用平台：** CLIProxyAPI / CPA 一类标准 API provider

#### 站点配置

| 字段 | 说明 | 示例 |
|------|------|------|
| **站点名称** | 自定义名称 | `本地 CPA` |
| **站点 URL** | CPA 暴露的 Base URL | `http://127.0.0.1:8317` |
| **平台类型** | 选择 `cliproxyapi` | - |

#### 账号凭证

CPA 这类站点推荐直接使用 **API Key**：

- 在「API Token」字段填入 CPA 提供的密钥
- 不建议把它当成可签到、可查余额、可账号登录的传统面板站

#### 特殊说明

- 本地默认地址常见为 `http://127.0.0.1:8317`
- 远端实例也可能通过 `cliproxy` / `cpa` 风格 URL 或响应头被自动识别
- 当前重点支持 **模型发现** 与 **代理调用**
- 不支持用户名密码登录、自动签到、站点余额 / 用户信息抓取

---

## 🌐 官方 API 端点接入

### OpenAI

**适用场景：** 直连 OpenAI 官方 API 或 OpenAI 兼容端点

#### 站点配置

| 字段 | 说明 | 示例 |
|------|------|------|
| **站点名称** | 自定义名称 | `OpenAI 官方` |
| **站点 URL** | OpenAI API 端点（**不含** `/v1` 后缀） | `https://api.openai.com` |
| **平台类型** | 选择 `openai` | - |
| **代理 URL** | （推荐）配置代理以访问 OpenAI | `http://proxy.example.com:7890` |

#### 账号凭证

**仅支持 API Key：**

- 在「API Token」字段填入：`sk-proj-xxxxxxxxxxxxxx`
- 不支持用户名密码登录（OpenAI 无此接口）

#### 功能限制

| 功能 | 支持情况 |
|------|----------|
| 模型列表获取 | ✅ 支持（`/v1/models`） |
| 代理调用 | ✅ 支持 |
| 余额查询 | Metapi 暂未接入余额查询 |
| 自动签到 | ❌ 不适用 |
| 账号令牌管理 | ❌ 不适用 |

---

### OpenRouter

选择 **OpenRouter** 预设，平台标识为 `openrouter`。输入 `openrouter.ai`、`https://openrouter.ai/api` 或完整地址均会使用 `https://openrouter.ai/api/v1`。已经作为 OpenAI 兼容接口添加的站点保留原配置。

| 手上的凭据 | 怎么添加 | 保存后可以做什么 |
|---|---|---|
| 普通 API Key | 在「API Key」中填写 | 发现可用模型，转发请求，按权限查看账户余额和累计消费 |
| 管理 Key | 在「管理 Key」中填写 | 查询余额和累计消费，新建或管理已有模型 Key |

管理 Key 仅用于管理。**「自动创建模型 Key」默认勾选，保存会在你的 OpenRouter 账号中新增一个名为 `metapi` 的模型 Key**。可填写大于零的 USD 消费限额，留空表示不限。取消勾选后，可随时在「账号令牌」中创建，或粘贴自己保留的完整模型 Key。

- 自动创建的模型 Key 会启用并设为默认。如需限制可用模型，可在创建后到 V2g 的「账号令牌」设置模型范围。也可以取消自动创建，直接在 V2g 令牌页指定范围并新建。
- 新建模型 Key 时，管理端会为这次操作分配一个编号。上游明确拒绝后，可以在原表单重试，管理端会沿用这个编号。
- OpenRouter 仅在创建成功时返回一次完整 Key，Metapi 会先保存再发现模型。创建结果不明时，请先到 [OpenRouter 的 Keys 页面](https://openrouter.ai/settings/keys) 核对，避免重复创建。模型发现失败可直接刷新模型。
- 普通同步会跳过 OpenRouter。令牌列表里的启停、移除和批量操作只影响本地记录。
- 余额为账户总额度减累计消费，单位为 USD，可能为负。受限赠送额度单独计算，不计入该余额。组织账号如提示无余额权限，可改用管理 Key 查询。查询失败会保留上次余额，转发状态不受影响。
- 仪表盘按连接合计余额。同一钱包的多个 Key 建议放在同一个管理连接下，分别添加为连接会重复计入余额。
- 通过 `GET /api/v1/models/user` 读取当前模型 Key 可用的文本对话模型，保留完整模型名和上下文长度。转发支持 Chat、Messages 和 Responses。固定的输入和输出价格按每百万 token 展示，浮动价格、无法换算的价格和额外按次收费不作固定报价。未取得单价时，使用日志仍沿用网关的通用用量估算，实际扣费以 OpenRouter 为准。

#### 管理已有 Key

在「账号令牌」打开「管理上游 Key」，选择启用中的 OpenRouter 管理连接。列表包含停用和过期的 Key，可以按名称或掩码搜索，核对上游状态、美元限额、重置周期、已用、剩余、到期时间和本地状态。组织级管理 Key 只显示默认工作区，工作区级管理 Key 只显示所属工作区。只有打开、切换连接或手动刷新时才读取清单。

- **在本地使用**。选中可用的 Key，粘贴保存过的完整值。服务端验证类型并比对 [Key 的 SHA-256 摘要](https://openrouter.ai/docs/guides/overview/auth/oauth#deep-link-to-the-users-key)。已通过其他入口粘贴的 Key 也会在列表中精确匹配。只有名称或掩码无法恢复完整值。
- **修改限额**。留空不提交，填 `0` 表示零美元，点「不限额」可取消限额。其他金额须至少为 0.000001 美元且小于 1000000 美元。保存只改金额，原有重置周期和其他设置保持不变。
- **停用和启用**。在这里停用或删除上游 Key 时，Metapi 会停用关联的本地令牌并停止使用它们转发请求。若在 OpenRouter 另行操作或 Key 已过期，请点「刷新列表」同步状态。恢复上游后，已停用的本地令牌仍需在令牌列表单独启用。
- **删除上游 Key**。确认前核对名称。若上游名称已变化，请重新打开列表核对后再删除。删除不可恢复，使用该 Key 的其他程序也会失效。本地记录会保留，仍可单独移除。当前连接使用的管理 Key 受保护。
- 关闭管理窗口不会取消已提交的操作。若提示“结果未确认”或“上游操作已完成，本地状态未同步”，请点「刷新列表」核对，成功读取后再继续操作。后一种情况只需同步本地状态，勿重复提交上游变更。切换连接身份或列表过期后，请重新打开列表。

如果停用上游 Key 后提示“本地状态未同步”，请**先刷新列表，确认本地令牌已停用，再到 OpenRouter 恢复 Key**。刷新时只核对上游当前状态。如果在刷新前就恢复了上游 Key，原本启用的本地令牌会保持启用，无需再次启用。

接口字段见 [OpenRouter OpenAPI](https://openrouter.ai/openapi.json)。

---

### OrcaRouter

**适用平台：** [OrcaRouter](https://docs.orcarouter.ai/integrations/overview) 官方 OpenAI 兼容网关

#### 站点配置

| 字段 | 说明 | 示例 |
|------|------|------|
| **站点名称** | 自定义名称 | `OrcaRouter 网关` |
| **站点 URL** | OrcaRouter API 端点（也可使用预设中的 `/v1` 地址） | `https://api.orcarouter.ai` |
| **平台类型** | 选择 `orcarouter` | - |

#### 账号凭证

**仅支持 API Key：**

- 在「API Token」字段填入：`sk-orca-xxxxxxxxxxxxxx`
- 不支持用户名密码登录（OrcaRouter 无此接口）

#### 功能限制

| 功能 | 支持情况 |
|------|----------|
| 模型列表获取 | ✅ 支持（`/v1/models`） |
| 代理调用 | ✅ 支持 |
| 余额查询 | Metapi 暂未接入余额查询 |
| 自动签到 | ❌ 不适用 |
| 账号令牌管理 | ❌ 不适用 |

---

### Cheaper Inference

**适用平台：** [Cheaper Inference](https://cheaperinference.com) 官方 OpenAI 兼容网关

#### 站点配置

| 字段 | 说明 | 示例 |
|------|------|------|
| **站点名称** | 自定义名称 | `Cheaper Inference 网关` |
| **站点 URL** | Cheaper Inference API 端点（也可使用预设中的 `/v1` 地址） | `https://api.cheaperinference.com` |
| **平台类型** | 选择 `cheaperinference` | - |

#### 账号凭证

**仅支持 API Key：**

- 在「API Token」字段填入：`ci_live_xxxxxxxxxxxxxx`
- 不支持用户名密码登录（Cheaper Inference 无此接口）

#### 功能限制

| 功能 | 支持情况 |
|------|----------|
| 模型列表获取 | ✅ 支持（`/v1/models`） |
| 代理调用 | ✅ 支持 |
| 余额查询 | Metapi 暂未接入余额查询 |
| 自动签到 | ❌ 不适用 |
| 账号令牌管理 | ❌ 不适用 |

---

### Nodecode

**适用平台：** [Nodecode](https://nodecode.ai/docs/cyber-litellm) 官方 OpenAI 兼容网关

#### 站点配置

| 字段 | 说明 | 示例 |
|------|------|------|
| **站点名称** | 自定义名称 | `Nodecode 网关` |
| **站点 URL** | Nodecode API 端点（也可使用预设中的 `/v1` 地址） | `https://api.nodecode.ai` |
| **平台类型** | 选择 `nodecode` | - |

#### 账号凭证

**仅支持 API Key：**

- 在「API Token」字段填入：`sk-nc-xxxxxxxxxxxxxx`
- 不支持用户名密码登录（Nodecode 无此接口）

#### 功能限制

| 功能 | 支持情况 |
|------|----------|
| 模型列表获取 | ✅ 支持（`/v1/models`） |
| 代理调用 | ✅ 支持 |
| 余额查询 | Metapi 暂未接入余额查询 |
| 自动签到 | ❌ 不适用 |
| 账号令牌管理 | ❌ 不适用 |

---

### Claude (Anthropic)

**适用场景：** 直连 Anthropic Claude API

#### 站点配置

| 字段 | 说明 | 示例 |
|------|------|------|
| **站点名称** | 自定义名称 | `Claude 官方` |
| **站点 URL** | Anthropic API 端点 | `https://api.anthropic.com` |
| **平台类型** | 选择 `claude` | - |

#### 账号凭证

**仅支持 API Key：**

- 在「API Token」字段填入：`sk-ant-api03-xxxxxxxxxxxxxx`

#### 功能限制

| 功能 | 支持情况 |
|------|----------|
| 模型列表获取 | ✅ 支持（`/v1/models`） |
| 代理调用 | ✅ 支持（自动转换 OpenAI ⇄ Claude 格式） |
| 余额查询 | ❌ 不支持 |
| 自动签到 | ❌ 不适用 |
| 账号令牌管理 | ❌ 不适用 |

**协议转换：** Metapi 自动处理 OpenAI 格式与 Claude Messages API 格式的双向转换，下游客户端可使用 OpenAI SDK 调用 Claude 模型。

---

### Gemini (Google)

**适用场景：** 直连 Google Gemini API

#### 站点配置

| 字段 | 说明 | 示例 |
|------|------|------|
| **站点名称** | 自定义名称 | `Gemini 官方` |
| **站点 URL** | Gemini API 端点 | `https://generativelanguage.googleapis.com` |
| **平台类型** | 选择 `gemini` | - |

#### 账号凭证

**仅支持 API Key：**

- 在「API Token」字段填入：`AIzaSyxxxxxxxxxxxxxx`

#### 功能限制

| 功能 | 支持情况 |
|------|----------|
| 模型列表获取 | ✅ 支持（`/v1beta/models`） |
| 代理调用 | ✅ 支持（自动转换 OpenAI ⇄ Gemini 格式） |
| 余额查询 | ❌ 不支持 |
| 自动签到 | ❌ 不适用 |
| 账号令牌管理 | ❌ 不适用 |

**协议转换：** Metapi 自动处理 OpenAI 格式与 Gemini `generateContent` API 格式的双向转换。

---

## 🧩 官方兼容预设

在 2.x 的「添加站点」中选择「常用服务」，核对自动填写的地址和平台类型。添加 API Key 连接时，**读取列表**会向上游查询模型，**预填推荐**会跳过列表验证，可在「高级设置」里修改模型。实际能用的模型和协议取决于上游授权。目录里有某个模型不代表当前套餐包含它。

编程套餐有使用范围限制，添加预设不会扩大授权。自建应用请使用厂商允许的 API 服务。

- [阿里云 Coding Plan](https://help.aliyun.com/zh/model-studio/coding-plan) 仅供订阅者本人在支持的编程工具中交互使用，禁止共享、自动化脚本和自建应用后端。请核对套餐专用 Key 和地址，误用通用 API 可能产生按量费用。
- [智谱 GLM Coding Plan](https://docs.bigmodel.cn/cn/coding-plan/usage-notes) 仅供订阅者本人在指定工具中使用，禁止共享。[个人版、团队版与标准 API 的 Key 不通用](https://docs.bigmodel.cn/cn/coding-plan/quick-start)。
- [火山方舟 Coding Plan 个人版](https://docs.volcengine.com/docs/ark/coding-plan-personal-faq?lang=zh) 的套餐额度仅在支持的工具中生效。[使用条款](https://docs.volcengine.com/docs/ark/subscription-package-service-terms-conditions?lang=zh)限定本人交互使用，禁止向未授权用户共享或转发。使用 `ark-code-latest` 时可在[方舟控制台选模型](https://docs.volcengine.com/docs/ark/coding-plan-personal-ai-other-tools?lang=zh)。

### 当前内置预设

| 预设 | 底层平台 | 默认地址 | 新建连接时 |
|------|------|------|------|
| 阿里云 Coding Plan / OpenAI | `openai` | `https://coding.dashscope.aliyuncs.com/v1` | 预填推荐 |
| 阿里云 Coding Plan / Claude | `claude` | `https://coding.dashscope.aliyuncs.com/apps/anthropic` | 预填推荐 |
| 智谱 Coding Plan / OpenAI | `openai` | `https://open.bigmodel.cn/api/coding/paas/v4` | 预填推荐 |
| 智谱 Coding Plan / Claude | `claude` | `https://open.bigmodel.cn/api/anthropic` | 预填推荐 |
| DeepSeek / OpenAI | `openai` | `https://api.deepseek.com/v1` | 预填推荐 |
| DeepSeek / Claude | `claude` | `https://api.deepseek.com/anthropic` | 预填推荐 |
| Kimi 国内站 / OpenAI | `openai` | `https://api.moonshot.cn/v1` | 读取列表 |
| Kimi 国内站 / Claude | `claude` | `https://api.moonshot.cn/anthropic` | 预填推荐 |
| Kimi 国际站 / OpenAI | `openai` | `https://api.moonshot.ai/v1` | 读取列表 |
| Kimi 国际站 / Claude | `claude` | `https://api.moonshot.ai/anthropic` | 预填推荐 |
| MiniMax / OpenAI | `openai` | `https://api.minimax.cn/v1` | 读取列表 |
| MiniMax / Claude | `claude` | `https://api.minimax.cn/anthropic` | 读取列表 |
| ModelScope / OpenAI | `openai` | `https://api-inference.modelscope.cn/v1` | 读取列表 |
| ModelScope / Claude | `claude` | `https://api-inference.modelscope.cn` | 预填推荐 |
| 豆包 Coding Plan / OpenAI | `openai` | `https://ark.cn-beijing.volces.com/api/coding/v3` | 预填推荐 |
| OpenRouter | `openrouter` | `https://openrouter.ai/api/v1` | 读取列表 |
| OrcaRouter / OpenAI | `orcarouter` | `https://api.orcarouter.ai/v1` | 读取列表 |
| 无限星河 | `openai` | `https://infistar.cc/v1` | 读取列表 |
| Cheaper Inference / OpenAI | `cheaperinference` | `https://api.cheaperinference.com/v1` | 读取列表 |
| Nodecode / OpenAI | `nodecode` | `https://api.nodecode.ai/v1` | 读取列表 |

MiniMax 新站点默认使用 `api.minimax.cn`，原有 `api.minimaxi.com` 地址仍能识别，不会被改写。[OrcaRouter](https://docs.orcarouter.ai/integrations/overview) 可用 `orcarouter/auto` 自动选模型。[ModelScope](https://github.com/modelscope/hermes-modelscope-api) 的静态候选只供参考，使用 Claude 兼容入口前请确认模型支持该协议。

#### DeepSeek 与 Kimi 余额

在官方 HTTPS 站点添加 API Key 后，连接会自动查询余额。已有连接可直接点「刷新余额」或等待定时任务。Kimi 国内站和国际站的 Key 不互通，请按开通区域选择预设。自建兼容站点不会向这几家厂商查询余额。

Kimi 国内站的可用余额和 DeepSeek 的人民币余额会按设置的汇率折算成美元显示。连接旁可查看原币金额和折算明细。DeepSeek 同时返回人民币和美元余额时，美元部分直接计入总额。例如，按默认汇率，14 元人民币和 3 美元合计显示为 5 美元。

两代管理端都在「系统设置 → 定时任务」提供「每 1 美元兑换人民币」，默认 7，允许 1 到 100 之间的小数，修改后在下次成功刷新余额时生效。

总余额与低余额提醒均使用美元。汇总按连接计，同一账户的多把 Key 分别添加为连接时会重复计入。两家接口都不提供累计消费。查询失败会保留上次成功的余额，连接仍按原状态转发。

添加连接时即使跳过模型验证，后台也会查询余额。若提示「连接已保存，余额刷新失败」，请检查余额查询权限或稍后单独刷新余额。已发现的模型和已建好的路由会保留，无需重复添加连接。

一次添加多把 Key 时，界面会汇总余额刷新失败的连接数，列出最多三个连接的名称和原因。连接已保存后可以先关闭添加窗口，后台会继续查询。完整结果可在程序日志中按连接编号查看。

#### 使用建议

1. 选中预设后，优先保留它自动填好的 URL
2. 如果你只是接一个普通自建网关，不想保留预设语义，再手动改回通用 `openai` / `claude`
3. 对官方预设来说，**不要机械地把 `/v1` 或 `/anthropic` 删掉**，以预设默认值为准

---

## 🔐 OAuth 连接接入

各提供方的授权范围、凭证选择和操作步骤见 [OAuth 管理](./oauth.md)。

---

## 🔧 高级配置

### 同协议时保留原始内容

如果上游能直接处理客户端的扩展字段、工具或思考签名，可在 V2g 的站点编辑器中展开「代理和请求头」，开启「同协议时保留原始内容」。开关默认关闭。1.x 编辑器不显示这个开关，保存站点时会保留原有设置。

普通 API Key 支持 Chat、Responses、Messages 和公开 Gemini，也支持 Responses compact 以及 Messages 和 Gemini 的计数请求。

使用订阅账号时，在「OAuth 管理」中打开「原文转发」，按站点开启。设置不会启用已停用的站点或账号。以下两种请求可保留原文和未改写的压缩正文，其余登录请求仍按常规方式处理。

- Codex CLI 的 Responses 请求携带与所选账号一致的 `ChatGPT-Account-Id`。HTTP 和 WebSocket 均可保留请求，普通生成请求需明确指定 `store: false`。安装标识和路由提示只随匹配的登录账号转发。
- Antigravity CLI 的原生请求使用所选登录账号的项目，模型和动作也一致。此时保留客户端的请求 ID、会话 ID 和生成配置。公开 Gemini API 仍按原来的方式接入。

Metapi 始终使用选中通道的上游凭据，不转发客户端 Cookie。仅对信任的站点开启，原文中的工具、上下文和客户端标识也会发送给该站点。

Payload 规则应用于 Gemini 生成请求本身。比如要修改温度，公开 Gemini 和 Antigravity 都填写 `generationConfig.temperature`，无需添加登录封装的 `request.` 前缀。

客户端通过 WebSocket 调用 `/v1/responses` 时，在「设置 → 路由与请求 → 高级设置」开启「Responses 上游使用 WebSocket」。上游也需支持 WebSocket。Metapi 为每个客户端单独连接上游，保留符合条件的 `response.create` 消息和上游事件。需要重建历史时会重新生成请求。账号禁用 WebSocket、配置了出站代理或上游拒绝升级时，Metapi 仍可通过 HTTP 转发。已发送并且结果不明确的请求不会自动重发。

**请求和响应分别判断是否保留原文。** 即使请求经过改写或兼容重发，响应仍可原样返回。

Sub2API 站点使用普通 API Key 原样转发 `/v1/responses` 时，HTTP 和 WebSocket 都保留客户端的 `store` 选择。省略时由上游决定是否保存响应。若不希望上游保存响应，请在请求里明确设置 `store: false`。非流式请求也会按原样发送。Codex 订阅仍使用 `store: false`。

- **请求正文**保留解压后 JSON 的空白和扩展字段。模型映射只改模型名，Gemini 优先改路径。原文字段不符合站点平台的固定要求、命中改写或服务等级规则、服务等级被规范化（如 `fast` 改为 `priority`）时，使用常规处理。需要解析文件、续接会话、转换协议或改变流式形态时也一样。
- **请求头**保留客户端提供的 `User-Agent`、`Accept`、`Accept-Language`、支持解压的 `Accept-Encoding` 和协议允许的客户端标识，平台要求固定的请求头除外。客户端 `Connection` 指定的字段不转发。站点开启「覆盖同名请求头」时，以站点自定义值为准。上游鉴权使用站点凭据。
  - Chat 沿用会话、轮次、beta 和 SDK 字段。Messages 保留 Anthropic、Claude 和 SDK 标识，同时支持使用 `x-api-key` 和 Bearer 的客户端。
  - Responses（含 compact）保留 OpenAI、ChatGPT、SDK 和 Codex 标识。OpenAI 的组织与项目头仅随这类请求转发。
  - 公开 Gemini 保留 `x-goog-api-client`，不转发客户端的计费项目头 `x-goog-user-project`。
- **HTTP 连接**直连上游时，Metapi 尽量沿用客户端的请求头顺序。HTTPS 请求没有显式 `Connection` 头时可以和上游协商 HTTP/2。配置了出站代理时仍经过该代理。原样请求不会自动跟随上游重定向，请配置最终的接口地址。两段连接各自建立，出口地址、TLS 握手和分帧可能不同。
- **HTTP 响应**按最后一次成功调用判断。普通 API Key 的协议、动作和返回形式都匹配时，原样返回解压后的正文，保留工具参数和思考内容。客户端看到的上游模型名可能与请求中的名称不同。登录通道仍按提供方的流程处理 HTTP 响应。
  - 上游的 `Content-Type` 必须与返回形式匹配。JSON（含 Gemini 流式数组）使用 `application/json` 或带 `+json` 后缀的 `application/*+json`，SSE 使用 `text/event-stream`。缺失或不匹配时，Metapi 回退到常规处理。

New API 和 Sub2API 的普通 API Key 开启原文转发后，可将公开 Gemini `v1beta` 请求直接发给上游。生成请求遇到端点缺失时，只有允许转换、没有返回用量且输出要求可兼容，才会尝试兼容端点。计数请求使用上游的 `countTokens`，部分网关版本会返回不支持。

上游拒绝原文后，Metapi 可按兼容规则重发处理后的请求。使用日志详情按发送顺序显示每次的正文处理方式，重试原因去重后汇总显示。

原样转发的流式回答开始返回后，不会换通道重发，也不会补上缺失的结束标记。上游中途报错或提前断开时，客户端可能只收到部分内容。若单个事件过大，内容仍会转发，但日志可能显示结束原因未知。

原样转发不会代填用量参数。如果需要 Chat 流式用量，请让客户端显式发送 `"stream_options":{"include_usage":true}`。上游没有报告且无法补查时，日志中的用量与费用会留空。

### 站点级代理

每个站点可单独配置代理，优先级高于全局 `SYSTEM_PROXY_URL`：

```
站点专用代理 > 全局系统代理 > 直连
```

**配置方式：**

1. 在站点编辑页面填写「代理 URL」字段
2. 格式：`http://proxy-host:port` 或 `socks5://proxy-host:port`
3. 支持 HTTP / HTTPS / SOCKS5 代理

### 站点权重

**全局权重（`global_weight`）：** 影响该站点下所有通道的路由概率。

- 默认值：`1.0`
- 范围：`0.1` ~ `10.0`
- 示例：
  - 设置为 `2.0` — 该站点通道被选中的概率翻倍
  - 设置为 `0.5` — 该站点通道被选中的概率减半

**配置位置：** 站点编辑页面 → 高级设置 → 全局权重

### 外部签到 URL

**适用场景：** 某些站点的签到接口非标准路径，或需要通过外部服务触发签到。

**配置方式：**

1. 在站点编辑页面填写「外部签到 URL」
2. Metapi 会向该 URL 发送 POST 请求执行签到
3. 请求头自动携带账号凭证

### API 请求地址池

现在不少站点已经不是“一个 URL 同时负责后台面板和 `/v1/*` API 请求”。

Metapi 当前支持把这两层拆开：

- **主站点 URL**：用于登录、签到、后台接口、系统访问令牌管理
- **API 请求地址池**：用于真正转发 `/v1/*`、`/chat/completions`、`/responses` 等模型请求

适合填写 API 请求地址池的场景：

1. 控制台地址和 API 网关地址不同
2. 同一个站点有多个 API host，需要健康切换
3. 你想保留面板地址不变，只把模型流量导向专用网关

简单理解：

```text
主站点 URL = 控制面
API 请求地址池 = 数据面
```

---

## 🔍 站点自动检测

Metapi 支持自动识别站点类型，当前检测优先级如下：

### 1. 官方预设检测

下列地址会优先识别成官方预设，并返回 `initializationPresetId`：

| URL / 特征 | 识别结果 |
|------|------|
| `coding.dashscope.aliyuncs.com/v1` | `codingplan-openai` |
| `coding.dashscope.aliyuncs.com/apps/anthropic` | `codingplan-claude` |
| `open.bigmodel.cn/api/coding/paas/v4` | `zhipu-coding-plan-openai` |
| `api.deepseek.com` 或 `api.deepseek.com/v1` | `deepseek-openai` |
| `api.deepseek.com/anthropic` | `deepseek-claude` |
| `api.moonshot.cn` 或 `api.moonshot.cn/v1` | `moonshot-openai` |
| `api.moonshot.cn/anthropic` | `moonshot-claude` |
| `api.moonshot.ai` 或 `api.moonshot.ai/v1` | `moonshot-intl-openai` |
| `api.moonshot.ai/anthropic` | `moonshot-intl-claude` |
| `api.minimax.cn` 或 `api.minimax.cn/v1`，旧地址 `api.minimaxi.com` 和 `api.minimaxi.com/v1` 也可识别 | `minimax-openai` |
| `api.minimax.cn/anthropic` 或 `api.minimaxi.com/anthropic` | `minimax-claude` |
| `api-inference.modelscope.cn/v1` | `modelscope-openai` |
| `api-inference.modelscope.cn` | `modelscope-claude` |
| `ark.cn-beijing.volces.com/api/coding/v3` | `doubao-coding-openai` |
| `openrouter.ai` | `openrouter` |
| `api.orcarouter.ai` 或 `api.orcarouter.ai/v1` | `orcarouter-openai` |
| `infistar.cc` 或 `infistar.cc/v1` | `infistar-openai` |
| `api.cheaperinference.com` 或 `api.cheaperinference.com/v1` | `cheaperinference-openai` |
| `api.nodecode.ai` 或 `api.nodecode.ai/v1` | `nodecode-openai` |

> [!NOTE]
> DeepSeek 和 Kimi 的官方预设要求 HTTPS。智谱的 `open.bigmodel.cn/api/anthropic` 也用于标准 API，仅凭地址不会判定为编程套餐。手动选定 `claude` 平台后，该地址能匹配 `zhipu-coding-plan-claude` 预设。

### 2. URL 特征检测

根据 URL 中的关键字自动识别：

| URL 特征 | 识别为 |
|----------|--------|
| `api.openai.com` | OpenAI |
| `api.anthropic.com` | Claude |
| `generativelanguage.googleapis.com` | Gemini |
| `chatgpt.com/backend-api/codex` | Codex |
| `127.0.0.1:8317` / `localhost:8317` / `cliproxy` | CLIProxyAPI / CPA |
| `anyrouter` | New API |
| `sub2api` | Sub2API |

### 3. 页面标题检测

访问站点首页，解析 `<title>` 标签识别平台类型。

### 4. API 探测

依次尝试各平台的特征接口：

- New API：`/api/status` 返回 `system_name`
- OpenAI：`/v1/models` 返回模型列表
- CPA：`/v0/management/openai-compatibility` 返回兼容信息或特征响应头

**手动指定：** 如果自动检测失败，可在添加站点时手动选择平台类型或直接选择官方预设。

---

## 📊 账号健康状态

Metapi 自动追踪每个账号的健康状态：

| 状态 | 说明 | 触发条件 |
|------|------|----------|
| `healthy` | 健康 | 最近请求成功，余额充足 |
| `degraded` | 降级 | 部分模型不可用，或余额不足 |
| `unhealthy` | 不健康 | 连续失败，或凭证过期 |
| `disabled` | 已禁用 | 手动禁用或站点禁用 |

会话连接首次查询余额失败也会记录健康状态。若站点明确拒绝会话凭据，连接会标记为已过期，请重新登录或绑定有效凭据。DeepSeek 和 Kimi 官方 API Key 的余额查询权限与模型转发独立，余额查询失败不会使连接过期。

**自动恢复：** `unhealthy` 状态的账号会定期重试，成功后自动恢复为 `healthy`。

---

## 📰 站点公告

Metapi 会定期抓取已接入站点的公告，并在首次发现时写入站内通知与「站点公告」页面。

当前支持的公告来源：

- `new-api`：读取 `/api/notice` 的全站公告
- `sub2api`：读取 `/api/v1/announcements` 的公告列表

行为约定：

1. 首次发现的公告会触发一次 Metapi 通知
2. 已经保存过的公告再次同步时只更新本地记录
3. `sub2api` 这类需要登录态的公告接口，会优先使用站点下已启用账号的会话令牌
4. 「站点公告」页面的清空操作只影响 Metapi 本地数据库

---

## 🛠️ 故障排查

### 问题：添加站点后无法获取模型列表

**可能原因：**

1. 站点 URL 填写错误
   - 通用平台常见是填根地址，错误地带上了不该带的 `/v1`
   - 官方预设则相反，**不要**把预设自动带出的 `/v1` / `/anthropic` / `/api/coding/...` 手动删掉
2. 网络不通（检查代理配置或防火墙）
3. 凭证无效（重新验证账号密码、Session 或 API Key）
4. 主站点 URL 和真实 API 请求地址不同，但还没配置 API 请求地址池

**解决方法：**

- 在站点详情页点击「测试连接」
- 查看「事件日志」中的错误信息
- 检查「代理日志」中的请求详情

### 问题：New API 账号提示「需要 New-API-User 头」

**原因：** 该站点是 New API 衍生版本，需要 User ID。

**解决方法：**

1. Metapi 会自动探测 User ID，通常无需手动配置
2. 如果自动探测失败，可在账号编辑页面的「额外配置」中手动填写：

   ```json
   {
     "platformUserId": 12345
   }
   ```

### 问题：CPA 为什么没有账号登录、签到、余额刷新

**原因：** `cliproxyapi` / CPA 在 Metapi 里按标准 API provider 处理，重点支持模型发现与代理调用，不按传统面板站处理。

**解决方法：**

- 直接使用 API Key 模式
- 不要再按「用户名密码登录 + 自动签到」的思路排查

### 问题：什么时候不该再用账号管理，而应该去 OAuth 管理

按[凭证类型与适用场景](./oauth.md#和普通站点-api-key-的区别)选择入口。

### 问题：签到失败

**可能原因：**

1. 凭证过期（Access Token 有效期到期）
2. 站点签到接口变更
3. 已经签到过（部分站点限制每日一次）

**解决方法：**

- 查看「签到记录」中的失败原因
- 尝试重新登录获取新凭证
- 配置「外部签到 URL」使用备用签到方式

### 问题：余额显示不准确

**原因：** 不同平台的余额单位不同。

**说明：**

- New API 使用站点声明的 `quota_per_unit` 换算余额和额度奖励，缺失或无效时按每单位 500000 额度计算。
- OpenAI / Claude / Gemini / CPA：官方或兼容 API 通常无余额查询接口，显示为 `N/A`

---

## 凭证选择建议

| 场景 | 推荐凭证类型 | 原因 |
|------|-------------|------|
| 个人站点，需要完整功能 | 用户名密码 / Access Token | 支持自动签到、账号令牌管理 |
| 共享账号，只读权限 | Access Token | 避免密码泄露 |
| 仅用于模型调用 | API Token | 最小权限原则 |
| Provider 原生账号 | [OAuth](./oauth.md) | 由 provider 授权并刷新连接 |

---

## 🔗 相关文档

- [配置说明](./configuration.md) — 环境变量与路由参数
- [OAuth 管理](./oauth.md) — 账号授权与重绑
- [客户端接入](./client-integration.md) — 下游应用配置
- [常见问题](./faq.md) — 故障排查与优化建议
