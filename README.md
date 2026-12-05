<div align="center">

<img src="docs/logos/logo-full.png" alt="Metapi" width="280">

**A relay for relays — aggregate scattered AI relay stations into one unified gateway**

<p>
Bring together all your New API / One API / OneHub / DoneHub / Veloera / AnyRouter / Sub2API sites
<br>
into <strong>one API Key, one endpoint</strong>, with automatic model discovery, smart routing, and cost optimization.
</p>

<p align="center">
  <a href="https://linux.do/t/topic/1671489" alt="LINUX DO">
    <img src="https://shorturl.at/ggSqS" alt="LINUX DO">
  </a>
</p>

<p align="center">
<a href="https://github.com/cita-777/metapi/releases">
  <img alt="GitHub Release" src="https://img.shields.io/github/v/release/cita-777/metapi?label=Release&logo=github&style=flat">
</a><!--
--><a href="https://github.com/cita-777/metapi/stargazers">
  <img alt="GitHub Stars" src="https://img.shields.io/github/stars/cita-777/metapi?style=flat&logo=github&label=Stars">
</a><!--
--><a href="https://github.com/cita-777/metapi/graphs/contributors">
  <img alt="Contributors" src="https://img.shields.io/github/contributors/cita-777/metapi?style=flat">
</a><!--
--><a href="https://deepwiki.com/cita-777/metapi">
  <img alt="Ask DeepWiki" src="docs/badges/deepwiki.svg">
</a><!--
--><a href="https://hub.docker.com/r/1467078763/metapi">
  <img alt="Docker Pulls" src="https://img.shields.io/docker/pulls/1467078763/metapi?style=flat&logo=docker&label=Docker%20Pulls">
</a><!--
--><a href="LICENSE">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-brightgreen?style=flat">
</a><!--
--><img alt="Node.js" src="https://img.shields.io/badge/Node.js-22.15%2B-339933?logo=node.js&style=flat"><!--
--><img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-5.x-3178C6?logo=typescript&style=flat">
</p>

<p align="center">
<a href="https://zeabur.com/templates/DOX5PR">
  <img alt="Deploy on Zeabur" src="https://zeabur.com/button.svg" height="28">
</a><!--
--><a href="https://render.com/deploy?repo=https://github.com/cita-777/metapi">
  <img alt="Deploy to Render" src="https://render.com/images/deploy-to-render-button.svg" height="28">
</a>
<!--
--><a href="https://zop.dev/zopday/app/deploy?image=1467078763/metapi:latest&port=4000">
  <img alt="Deploy on ZopDay" src="https://zop.dev/deploytozopday-inkhard.svg" height="28">
</a>
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> |
  <a href="README_CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://metapi.cita777.me"><strong>Docs</strong></a> ·
  <a href="https://metapi.cita777.me/getting-started">Quick Start</a> ·
  <a href="https://metapi.cita777.me/deployment">Deployment</a> ·
  <a href="https://metapi.cita777.me/configuration">Configuration</a> ·
  <a href="https://metapi.cita777.me/client-integration">Client Integration</a> ·
  <a href="https://metapi.cita777.me/faq">FAQ</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

</div>

---

## 🌐 Live Demo

> Try Metapi without deploying — full-featured demo instance:

| | |
|---|---|
| 🔗 **Demo URL** | [metapi-t9od.onrender.com](https://metapi-t9od.onrender.com/) |
| 🔑 **Admin Token** | `123456` |

> **⚠️ Security Notice**: This is a public demo. **Do NOT enter any real API keys, credentials, or site information.** Data may be reset at any time.

> **ℹ️ Note**: Demo runs on Render free tier + OpenRouter free models (only `:free` suffixed models available). First visit may take 30-60s to wake up.

---

## About

The AI ecosystem is seeing a growing number of aggregation relay stations based on New API / One API and similar projects. Managing balances, model lists, and API keys across multiple sites is scattered and time-consuming.

**Metapi** acts as the **Meta-Aggregation Layer** on top of these relay stations, unifying multiple sites into **one endpoint (with configurable per-project downstream API Keys)** — all downstream tools (Cursor, Claude Code, Codex, Open WebUI, etc.) can seamlessly access all models. Supported upstream connections include:

- Aggregation panels: [New API](https://github.com/QuantumNous/new-api), [One API](https://github.com/songquanpeng/one-api), [OneHub](https://github.com/MartialBE/one-hub), [DoneHub](https://github.com/deanxv/done-hub), [Veloera](https://github.com/Veloera/Veloera), [AnyRouter](https://anyrouter.top), and [Sub2API](https://github.com/Wei-Shaw/sub2api).
- Compatible endpoints: OpenAI / Claude / Gemini APIs, `cliproxyapi` / CPA, [OrcaRouter](https://www.orcarouter.ai), and [Cheaper Inference](https://cheaperinference.com).
- Official presets: Alibaba Cloud / Zhipu / Doubao Coding Plan, DeepSeek, Moonshot (Kimi), MiniMax, ModelScope, OrcaRouter, Infinite Galaxy, and Cheaper Inference.
- OAuth connections: Codex, Claude, Gemini CLI, and Antigravity.

For setup details, see [Upstream Integration](./docs/en/upstream-integration.md) and [OAuth Management](./docs/en/oauth.md).

| Pain Point | How Metapi Solves It |
| --- | --- |
| One key per site, tedious client config | **Unified proxy endpoint + optional per-project downstream keys** — all site models auto-aggregated under `/v1/*` |
| No idea which site offers the cheapest model | **Smart routing** auto-selects the optimal channel by cost, balance, and usage |
| Site goes down, manual switching is a hassle | **Auto-failover** — failed channels cool down and traffic shifts automatically |
| Balances scattered everywhere | **Centralized dashboard** — at-a-glance overview with low-balance alerts |
| Daily check-ins across sites | **Auto check-in** — scheduled execution with reward tracking |
| Don't know which site has which models | **Auto model discovery** — new upstream models appear with zero config |

---

<a id="sponsors"></a>

<details>
<summary>❤️ Sponsors</summary>

Thank you to all our sponsors for supporting the project's long-term feature development and maintenance. We are also grateful to every user, contributor, and community member for using, testing, sharing, and improving Metapi.

<div>
  <p>
    <a href="https://www.ipwo.net/?ref=githubmetapi">
      <img src="docs/sponsors/ipwo.png" alt="IPWO Residential Proxies" width="100%">
    </a>
  </p>
  <p>
    IPWO covers 195+ regions with dynamic residential proxies, static residential proxies, and unlimited residential proxies supporting HTTP, HTTPS, and SOCKS5 protocols. Built for AI developers and API applications requiring multi-region network access, ideal for AI model calls, API access, automation, and data scraping. Free testing available with exclusive promo code: <code>0205</code>. Welcome to explore via the <a href="https://www.ipwo.net/?ref=githubmetapi">exclusive link</a>.
  </p>
  <p>
    <a href="https://www.infistar.cc/register?aff=JK4FA3JK&ref_source=link">
      <img src="docs/sponsors/infistar-banner.png" alt="Infistar.cc" width="100%">
    </a>
  </p>
  <p>
    Thank you to <a href="https://www.infistar.cc/register?aff=JK4FA3JK&ref_source=link">Infistar.cc</a> for sponsoring Metapi and providing another upstream option for smart routing:<br>
    ⚡ Stable, efficient model channels: prices as low as 10% of official rates, transparent model multipliers, and redundant nodes to reduce the impact of rate limits, 429 errors, and disconnections.<br>
    🧠 Access to major models in one place: use one API Key for Claude, ChatGPT, Gemini, Kimi, GLM, DeepSeek, and more.<br>
    🔀 Works with Metapi smart routing: connect it as an OpenAI-, Claude-, or Gemini-compatible upstream and use model discovery, cost-based selection, and failover with Cursor, Claude Code, Codex, Open WebUI, and other tools.<br>
    🎁 Metapi user offer: register through the <a href="https://www.infistar.cc/register?aff=JK4FA3JK&ref_source=link">referral link</a> for USD 5 in trial credits / an exclusive first top-up offer, then add the upstream and start making requests.
  </p>
</div>

</details>

---

## Screenshots

<table>
  <tr>
    <td align="center">
      <img src="docs/screenshots/dashboard.png" alt="dashboard" style="width:100%;height:auto;"/>
      <div><b>Dashboard</b> — Balance distribution, spending trends, system overview</div>
    </td>
    <td align="center">
      <img src="docs/screenshots/model-marketplace.png" alt="model-marketplace" style="width:100%;height:auto;"/>
      <div><b>Model Marketplace</b> — Cross-site model coverage, pricing comparison, measured metrics</div>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="docs/screenshots/routes.png" alt="routes" style="width:100%;height:auto;"/>
      <div><b>Smart Routing</b> — Multi-channel probability distribution, cost-priority routing</div>
    </td>
    <td align="center">
      <img src="docs/screenshots/accounts.png" alt="accounts" style="width:100%;height:auto;"/>
      <div><b>Account Management</b> — Multi-site multi-account, health state tracking</div>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="docs/screenshots/sites.png" alt="sites" style="width:100%;height:auto;"/>
      <div><b>Site Management</b> — Upstream site configuration and status overview</div>
    </td>
    <td align="center">
      <img src="docs/screenshots/tokens.png" alt="tokens" style="width:100%;height:auto;"/>
      <div><b>Token Management</b> — API Token lifecycle management</div>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="docs/screenshots/playground.png" alt="playground" style="width:100%;height:auto;"/>
      <div><b>Model Playground</b> — Interactive online model testing</div>
    </td>
    <td align="center">
      <img src="docs/screenshots/checkin.png" alt="checkin" style="width:100%;height:auto;"/>
      <div><b>Check-in Log</b> — Auto check-in status and reward tracking</div>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="docs/screenshots/proxy-logs.png" alt="proxy-logs" style="width:100%;height:auto;"/>
      <div><b>Usage Logs</b> — Proxy request logs and cost breakdown</div>
    </td>
    <td align="center">
      <img src="docs/screenshots/monitor.png" alt="monitor" style="width:100%;height:auto;"/>
      <div><b>Availability Monitor</b> — Channel health real-time monitoring</div>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="docs/screenshots/settings.png" alt="settings" style="width:100%;height:auto;"/>
      <div><b>System Settings</b> — Global parameters and security configuration</div>
    </td>
    <td align="center">
      <img src="docs/screenshots/notification-settings.png" alt="notification-settings" style="width:100%;height:auto;"/>
      <div><b>Notification Settings</b> — Multi-channel alert and push configuration</div>
    </td>
  </tr>
</table>

---

## Architecture Overview

**Downstream Clients** (Cursor · Claude Code · Codex · Open WebUI · Cherry Studio, etc.)
&emsp;↓ &ensp;`Authorization: Bearer <PROXY_TOKEN>`
**Metapi Gateway**
&emsp;• Unified `/v1` proxy for core OpenAI / Claude-compatible endpoints (Responses, Chat Completions, Messages, Completions, Embeddings, Images, Models)
&emsp;• Smart Routing Engine — weighted selection by cost, balance, and availability; auto-cooldown & retry on failure
&emsp;• Model Discovery — auto-aggregates all upstream models with zero config
&emsp;• Format Conversion — transparent bidirectional OpenAI ⇄ Claude conversion
&emsp;• Auto Check-in · Balance Management · Alerts & Notifications · Data Dashboard
&emsp;↓
**Upstream Platforms** (New API · One API · OneHub · DoneHub · Veloera · AnyRouter · Sub2API …)

---

## Features

### Unified Proxy Gateway

- Compatible with **OpenAI** and **Claude** downstream formats, works with all mainstream clients
- Supports Responses / Chat Completions / Messages / Completions (Legacy) / Embeddings / Images / Models, plus standard `/v1/files`
- Full SSE streaming support with automatic format conversion (OpenAI <-> Claude)

### Smart Routing Engine

- Auto-discovers all available models from upstream sites — **zero-config** route table generation
- Four-tier cost signal: **measured cost -> account-configured cost -> catalog reference price -> default fallback**
- Multi-channel probabilistic distribution weighted by cost (40%), balance (30%), and usage (30%)
- Failed channels auto-cool down (default 10-minute cooldown)
- Auto-retry on failure with automatic channel switching
- Routing decisions are visually explainable — every choice is transparent and auditable

<div align="center">
  <img src="docs/screenshots/routes.png" alt="smart-routing-detail" width="700"/>
  <p><sub>Smart Routing UI — supports exact match, wildcards, probability distribution, and more routing strategies</sub></p>
</div>

### Multi-Platform Aggregation

| Platform | Adapter | Description |
| --- | --- | --- |
| **New API** | `new-api` | Next-gen LLM gateway |
| **One API** | `one-api` | Classic OpenAI API aggregation |
| **OneHub** | `onehub` | Enhanced One API fork |
| **DoneHub** | `done-hub` | Enhanced OneHub fork |
| **Veloera** | `veloera` | API gateway platform |
| **AnyRouter** | `anyrouter` | Universal routing platform |
| **Sub2API** | `sub2api` | Subscription-based relay |
| **OrcaRouter** | `orcarouter` | Official OpenAI-compatible gateway |
| **Cheaper Inference** | `cheaperinference` | Official OpenAI-compatible gateway |

Adapters cover shared capabilities such as model discovery and proxy integration; balance access and token management are available only where the upstream exposes those APIs (OrcaRouter and Cheaper Inference currently do not); login, check-in, and user-info flows vary by platform.

### Account & Token Management

- **Multi-site, multi-account**: Each site supports multiple accounts, each account can hold multiple API tokens
- **Health tracking**: `healthy` / `unhealthy` / `degraded` / `disabled` four-state machine
- **Encrypted credential storage**: All sensitive credentials are encrypted in the local database
- **Auto-renewal**: Tokens are automatically re-authenticated when expired
- **Cascading control**: Disabling a site automatically disables all associated accounts

### Model Marketplace

- Cross-site model coverage overview: which models are available, how many accounts cover them, pricing comparison
- Latency, success rate, and other measured metrics
- Upstream model catalog caching with brand classification (OpenAI, Anthropic, Google, DeepSeek, etc.)
- Interactive model tester for online verification

<div align="center">
  <img src="docs/screenshots/model-marketplace.png" alt="model-marketplace-detail" width="700"/>
  <p><sub>Model Marketplace — browse all available models' coverage, pricing, and performance metrics in one place</sub></p>
</div>

### Auto Check-in

- Cron-scheduled automatic check-in (default: daily at 08:00)
- Smart reward parsing with failure notifications
- Per-account execution with enable/disable control
- Full check-in logging with history queries
- Concurrency locking to prevent duplicate check-ins

### Balance Management

- Scheduled balance refresh (default: every hour), batch updates for all active accounts
- Income tracking: daily/cumulative income with spending trend analysis
- Balance fallback estimation: infer balance changes from proxy logs when API is unavailable
- Auto re-login on credential expiry

### Alerts & Notifications

Five notification channels supported:

| Channel | Description |
| --- | --- |
| **Webhook** | Custom HTTP push |
| **Bark** | iOS push notifications |
| **ServerChan** | WeChat notifications |
| **Telegram Bot** | Telegram message notifications |
| **SMTP Email** | Standard email notifications |

Alert scenarios: low balance warning, site/account anomalies, check-in failures, proxy request failures, token expiry reminders, daily summary reports. Alert cooldown mechanism (default: 300 seconds) prevents duplicate notifications.

### Data Dashboard

- Site balance pie chart, daily spending trend graphs
- Global search (sites, accounts, models)
- System event logs, proxy request logs (model, status, latency, token usage, cost estimation)

<div align="center">
  <img src="docs/screenshots/dashboard.png" alt="dashboard-detail" width="700"/>
  <p><sub>Data Dashboard — balance distribution, spending trends, system health at a glance</sub></p>
</div>

### Model Playground

- Interactive chat testing to instantly verify model availability and response quality
- Select any routed model to compare outputs across different channels
- Streaming / non-streaming dual mode testing

<div align="center">
  <img src="docs/screenshots/playground.png" alt="playground-detail" width="700"/>
  <p><sub>Model Playground — interactive online testing, verify model availability and response quality</sub></p>
</div>

### Lightweight Deployment

- **Single Docker container** with a default local data directory, plus optional external MySQL / PostgreSQL runtime DB
- Docker images and server Release Bundles support `amd64` and `arm64` deployments
- Full data import/export for worry-free migration

---

## Quick Start

<a href="https://zeabur.com/templates/DOX5PR">
  <img alt="Deploy on Zeabur" src="https://zeabur.com/button.svg" height="28">
</a>
<a href="https://render.com/deploy?repo=https://github.com/cita-777/metapi">
  <img alt="Deploy to Render" src="https://render.com/images/deploy-to-render-button.svg" height="28">
</a>
<a href="https://zop.dev/zopday/app/deploy?image=1467078763/metapi:latest&port=4000">
  <img alt="Deploy on ZopDay" src="https://zop.dev/deploytozopday-inkhard.svg" height="28">
</a>

### Docker Compose (Recommended)

```bash
mkdir metapi && cd metapi

cat > docker-compose.yml << 'EOF'
services:
  metapi:
    image: 1467078763/metapi:latest
    ports:
      - "4000:4000"
    volumes:
      - ./data:/app/data
      - ./runtime:/app/runtime
    environment:
      AUTH_TOKEN: ${AUTH_TOKEN:?AUTH_TOKEN is required}
      PROXY_TOKEN: ${PROXY_TOKEN:?PROXY_TOKEN is required}
      CHECKIN_CRON: "0 8 * * *"
      BALANCE_REFRESH_CRON: "0 * * * *"
      PORT: ${PORT:-4000}
      DATA_DIR: /app/data
      UPDATE_CENTER_RUNTIME_DIR: /app/runtime
      UPDATE_CENTER_RUNTIME_PERSISTENT: "true"
      TZ: ${TZ:-Asia/Shanghai}
    restart: unless-stopped
EOF

# Set tokens and start
# AUTH_TOKEN = Admin panel login token (enter this value when logging in)
export AUTH_TOKEN=your-admin-token
# PROXY_TOKEN = Token for downstream clients to call /v1/*
export PROXY_TOKEN=your-proxy-sk-token
docker compose up -d
```

<details>
<summary><strong>One-line Docker command</strong></summary>

```bash
docker run -d --name metapi \
  -p 4000:4000 \
  -e AUTH_TOKEN=your-admin-token \
  -e PROXY_TOKEN=your-proxy-sk-token \
  -e TZ=Asia/Shanghai \
  -e UPDATE_CENTER_RUNTIME_PERSISTENT=true \
  -v ./data:/app/data \
  -v ./runtime:/app/runtime \
  --restart unless-stopped \
  1467078763/metapi:latest
```

</details>

After starting, visit `http://localhost:4000` and log in with your `AUTH_TOKEN`!

> [!NOTE]
> Docker images and server Release Bundles support `amd64` and `arm64` server deployments.
> The in-app updater requires a persistent `/app/runtime` volume for atomic switching and rollback.

<!-- markdownlint-disable-next-line MD028 -->
> [!IMPORTANT]
> Make sure to change `AUTH_TOKEN` and `PROXY_TOKEN` — do not use default values. Data is stored in the `./data` directory and persists across upgrades.

> [!TIP]
> The initial admin token is the `AUTH_TOKEN` configured at startup.
> If running outside Compose without explicitly setting `AUTH_TOKEN`, the default is `change-me-admin-token` (for local debugging only).
> The desktop installer falls into this category on first launch too: if you do not inject `AUTH_TOKEN`, the default admin token is also `change-me-admin-token`.
> If you change the admin token in the Settings panel, use the new token for subsequent logins.

For Docker Compose, desktop installers, reverse proxy, upgrades, and database options, see [Deployment Guide](docs/en/deployment.md).

---

## Documentation

> Docs site (VitePress) local preview:
>
> ```bash
> npm run docs:dev
> ```
>
> Docs site build:
>
> ```bash
> npm run docs:build
> ```
>
> GitHub Actions publishing: changes to website files on `main` trigger `.github/workflows/docs-pages.yml` and deploys to GitHub Pages.
> First-time setup in repository settings:
> `Settings -> Pages -> Build and deployment -> Source: GitHub Actions`

| Category | Link | Description |
| --- | --- | --- |
| Docs Home | [docs/index.md](docs/index.md) | Publishable docs portal with nav/sidebar/search |
| Docs Maintenance | [docs/en/README.md](docs/en/README.md) | Maintenance and contributor-oriented docs entry |
| Quick Start | [docs/en/getting-started.md](docs/en/getting-started.md) | Get running in 10 minutes |
| Deployment | [docs/en/deployment.md](docs/en/deployment.md) | Docker Compose, reverse proxy, upgrades |
| Configuration | [docs/en/configuration.md](docs/en/configuration.md) | All environment variables and routing params |
| Client Integration | [docs/en/client-integration.md](docs/en/client-integration.md) | Open WebUI / Cherry Studio / Cursor, etc. |
| Operations | [docs/en/operations.md](docs/en/operations.md) | Backup, logging, health checks |
| FAQ | [docs/en/faq.md](docs/en/faq.md) | Common errors and fixes |
| FAQ/Tutorial Contribution | [docs/en/community/faq-tutorial-guidelines.md](docs/en/community/faq-tutorial-guidelines.md) | Templates and workflow for community knowledge |

---

## Environment Variables

### Basic Configuration

| Variable | Description | Default |
| --- | --- | --- |
| `AUTH_TOKEN` | Admin panel login token (**must change**) | `change-me-admin-token` |
| `PROXY_TOKEN` | Proxy API Bearer Token (**must change**) | `change-me-proxy-sk-token` |
| `PORT` | Service listening port | `4000` |
| `DATA_DIR` | Data directory for local runtime data | `./data` |
| `UPDATE_CENTER_RUNTIME_DIR` | Runtime directory for in-app upgrades | `./runtime` |
| `UPDATE_CENTER_RUNTIME_PERSISTENT` | Mark the runtime volume persistent and enable upgrade capability | `false` |
| `TZ` | Timezone | `Asia/Shanghai` |
| `ACCOUNT_CREDENTIAL_SECRET` | Account credential encryption key | Defaults to `AUTH_TOKEN` |

### Scheduled Tasks

| Variable | Description | Default |
| --- | --- | --- |
| `CHECKIN_CRON` | Auto check-in cron expression | `0 8 * * *` |
| `BALANCE_REFRESH_CRON` | Balance refresh cron expression | `0 * * * *` |

<details>
<summary><strong>Smart Routing, Notification & Security Configuration</strong></summary>

See [docs/en/configuration.md](docs/en/configuration.md) for full details on smart routing parameters, notification channels (Webhook / Bark / ServerChan / Telegram / SMTP), and security settings (IP allowlist).

</details>

Full configuration reference: [docs/en/configuration.md](docs/en/configuration.md)

---

## Proxy API Endpoints

Metapi exposes standard OpenAI / Claude compatible endpoints:

| Endpoint | Method | Description |
| --- | --- | --- |
| `/v1/responses` | POST | OpenAI Responses |
| `/v1/chat/completions` | POST | OpenAI Chat Completions |
| `/v1/messages` | POST | Claude Messages |
| `/v1/completions` | POST | OpenAI Completions (Legacy) |
| `/v1/embeddings` | POST | Embeddings |
| `/v1/images/generations` | POST | Image Generation |
| `/v1/files` | POST / GET | OpenAI Files upload and list |
| `/v1/files/:fileId` | GET / DELETE | OpenAI Files retrieve metadata and delete |
| `/v1/files/:fileId/content` | GET | OpenAI Files raw content |
| `/v1/models` | GET | List all available models |

Include `Authorization: Bearer <PROXY_TOKEN>` in request headers.

The global `PROXY_TOKEN` works by default.
From `System Settings -> Downstream API Key Strategy` you can create multiple project-level downstream keys with individual configuration:

- Expiration time (expiresAt)
- Cost and request limits (MaxCost / MaxRequests)
- Model allowlist (SupportedModels, supports exact/glob/re:regex)
- Route allowlist (AllowedRouteIds)
- Site weight multipliers (SiteWeightMultipliers, control per-project upstream preference ratios)

---

## Client Integration

Compatible with all OpenAI API-compatible clients:

| Setting | Value |
| --- | --- |
| **Base URL** | `https://your-domain.com` (clients usually append `/v1` automatically) |
| **API Key** | Your configured `PROXY_TOKEN` |
| **Model List** | Auto-fetched from `GET /v1/models` |

Standard OpenAI `/v1/files` workflows are also supported for clients that use the official file API.

For detailed per-client setup, examples, and troubleshooting, see [docs/en/client-integration.md](docs/en/client-integration.md).

---

## Tech Stack

| Layer | Technology |
| --- | --- |
| **Backend** | [Fastify](https://fastify.dev) — High-performance Node.js framework |
| **Frontend** | [React 18](https://react.dev) + [Vite](https://vitejs.dev) |
| **Language** | [TypeScript](https://www.typescriptlang.org) — End-to-end type safety |
| **Styling** | [Tailwind CSS v4](https://tailwindcss.com) — Utility-first CSS framework |
| **Database** | SQLite / MySQL / PostgreSQL + [Drizzle ORM](https://orm.drizzle.team) |
| **Charts** | [VChart](https://visactor.io/vchart) (@visactor/react-vchart) |
| **Scheduling** | [node-cron](https://github.com/node-cron/node-cron) |
| **Containerization** | Docker (Debian slim) + Docker Compose |
| **Testing** | [Vitest](https://vitest.dev) |

---

## Local Development

```bash
# Install dependencies
npm install

# Run database migrations
npm run db:migrate

# Start dev environment (frontend + backend hot reload)
npm run dev
```

```bash
npm run build          # Build frontend + backend
npm run build:web      # Build frontend only (Vite)
npm run build:server   # Build backend only (TypeScript)
npm run dist:desktop:mac:intel # Build mac Intel (x64) desktop installer
npm test               # Run all tests
npm run test:watch     # Watch mode
npm run db:generate    # Generate Drizzle migration files
```

---

## Related Projects

### Compatible Upstream Platforms

| Project | Description |
| --- | --- |
| [New API](https://github.com/QuantumNous/new-api) | Next-gen LLM gateway, one of Metapi's primary upstreams |
| [One API](https://github.com/songquanpeng/one-api) | Classic OpenAI API aggregation |
| [OneHub](https://github.com/MartialBE/one-hub) | Enhanced One API fork |
| [DoneHub](https://github.com/deanxv/done-hub) | Enhanced OneHub fork |
| [Veloera](https://github.com/Veloera/Veloera) | API gateway platform |

### Referenced & Used Projects

| Project | Description |
| --- | --- |
| [All API Hub](https://github.com/qixing-jk/all-api-hub) | Browser extension — all-in-one relay account manager, Metapi's original inspiration |
| [LLM Metadata](https://github.com/nicepkg/llm-metadata) | LLM model metadata library, used for model description reference |
| [New API](https://github.com/QuantumNous/new-api) | Platform adapter reference implementation |

---

## Data & Privacy

Metapi is fully self-hosted. All data (accounts, tokens, routes, logs) stays in your own deployment environment. No data is sent to any third party. Proxy requests are transmitted directly between your server and upstream sites only.

---

## Contributing

All forms of contribution are welcome!

- Report bugs — [Submit an Issue](https://github.com/cita-777/metapi/issues)
- Feature suggestions — [Start a Discussion](https://github.com/cita-777/metapi/issues)
- Code contributions — [Submit a Pull Request](https://github.com/cita-777/metapi/pulls)
- Contributing guide — [CONTRIBUTING.md](CONTRIBUTING.md)
- Code of conduct — [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

---

## Security

If you discover a security issue, please refer to [SECURITY.md](SECURITY.md) and report it privately.

---

## License

[MIT](LICENSE)

---

## Thanks

Thanks to everyone who has contributed code, bug reports, ideas, and real-world feedback to Metapi. A lot of the product polish in this project came directly from community usage and iteration.

Special thanks to all contributors:

<!-- metapi-contributors:start -->
<a href="https://github.com/cita-777/metapi/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=cita-777/metapi" alt="Contributors" />
</a>
<!-- metapi-contributors:end -->

---

## Star History

[![Star History Chart](https://star-history.dera.page/svg?repos=cita-777/metapi&type=date&legend=top-left&v=2)](https://star-history.dera.page/#cita-777/metapi&type=date&legend=top-left)

---

<div align="center">

**If Metapi helps you, a Star is the best support!**

<sub>Built with love by the AI community</sub>

</div>
