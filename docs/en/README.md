# Documentation Maintenance and Contribution {#文档维护与贡献}

> The `/README` route is retained for compatibility with old links and maintenance workflows. The public entry point for all users is always the [official homepage](/).

## Who this page is for {#这页适合谁}

- Documentation maintainers: adjust navigation, restructure content, and check whether the homepage still focuses on public-facing information.
- FAQ / tutorial contributors: add troubleshooting experience, integration instructions, and case studies.
- Feature release or operations owners: align documentation entry points, screenshots, and indexes after capability changes.

## Documentation site operation {#文档站运行}

Local preview:

```bash
npm run docs:dev
```

Build the static site:

```bash
npm run docs:build
```

To enable the site, select **GitHub Actions** under **Settings → Pages → Build and deployment → Source**. The Docs Pages workflow builds and publishes site changes merged into `main`.

## Homepage and brand assets {#首页与品牌资源}

`docs/index.md` and `docs/zh/index.md` share the homepage component `docs/.vitepress/theme/HomePage.vue`. Documentation pages use the default theme’s sidebar, search, and pagination.

For source locations, page generation, and translation submissions, see [Site Language and Documentation Translation](./translation.md).

The outline and expressions of Plush π are uniformly defined by `src/brand/pi.ts`. After changes, run `npm run brand:assets` to sync the icons for the official site, admin console, desktop, and README, then run the relevant tests and builds. `piDom.ts` only handles display and lifecycle and does not request business data; the status toggle on the official site is a clearly labeled demo.

## Content map {#内容地图}

| Content area | Primary page | When to update here |
|------|--------|------------|
| Public first impression, product positioning, core entry points | [official homepage](/) | When adjusting the public landing page information architecture, homepage CTA, or above-the-fold navigation |
| New user deployment and first request | [Getting Started](./getting-started.md) | When the new installation flow, default port, or first-call steps change |
| Upstream platform selection and connection methods | [Upstream Integration](./upstream-integration.md) | When platform support scope, official presets, API request endpoint pools, or auto-detection rules change |
| Provider OAuth authorization | [OAuth Management](./oauth.md) | When supported OAuth providers, authorization flow, callback method, or automatic rebinding capability change |
| Production deployment and rollback | [Deployment Guide](./deployment.md) | When Docker Compose, reverse proxy, or upgrade/rollback policies change |
| In-app one-click upgrade | [Deployment Guide](./deployment.md) | When in-app Release upgrades, runtime persistence, or rollback policies change |
| Environment variables, parameters, and configuration items | [Configuration](./configuration.md) | When UI entry points such as the settings page / notification settings / downstream keys change, or when deployment-level parameters that remain env-only change |
| Client and tool integration | [Client Integration](./client-integration.md) | When integration methods for Open WebUI, Cherry Studio, Cursor, etc. change |
| Scripted calls to the admin console | [Management API](./management-api.md) | When you need to document how to batch import sites/accounts with scripts or integrate with external automation |
| Operations troubleshooting and routine maintenance | [Operations Manual](./operations.md) / [FAQ](./faq.md) | When new troubleshooting cases, backup and restore, health checks, or typical errors change |
| FAQ / tutorial collaboration and knowledge capture | [FAQ/Tutorial Contribution Guidelines](./community/faq-tutorial-guidelines.md) | When adding tutorials, FAQ templates, or content submission workflows |
| Repository directory and organization conventions | [Directory Conventions](./project-structure.md) | When directory structure, archiving policy, or naming conventions change |
| Architecture drift checks | [Drift checks and tracked debt](./engineering/harness-engineering.md) | When the scope of automated checks or the handling of known debt changes |

## Maintenance conventions {#维护约定}

- The [official homepage](/) is the only public landing page. Do not duplicate another `文档中心总览` in `/README` or other theme pages.
- Prefer strengthening existing pages before deciding whether to add new ones. Expand routes only when the audience, content boundaries, and long-term maintainers are all clear.
- Navigation, sidebars, and page titles should reflect the separation between public entry points and maintenance entry points, avoiding two homepages competing for attention.
- For internal links, prefer in-site clean URLs to ensure VitePress build output and deployment paths stay consistent.
- When UI, architecture, or process changes are involved, also check whether homepage screenshots, architecture diagrams, and related descriptions still match the current product.
- The official site integration diagram is maintained by `docs/.vitepress/theme/GatewayArchitecture.vue`; node links must stay in sync with the client and upstream documentation. After changing official site titles, run `node scripts/brand/generate-heading-fonts.mjs` to update the local Chinese font subset, and check the mobile wordmark and the π boundary.

## Pre-update checklist {#更新前自检}

1. First confirm who the target audience is and which existing page the content belongs on.
2. If navigation changes, update `nav` and `sidebar` in `docs/.vitepress/locales.ts`.
3. Check whether newly added or modified internal links can still be naturally discovered within the site; do not hide key entry points only on a single page.
4. Run `npm run docs:build` to confirm no build errors were introduced, and additionally spot-check key entry points and internal links.

## Related entries {#相关入口}

- [FAQ/Tutorial Contribution Guidelines](./community/faq-tutorial-guidelines.md)
- [Back to Documentation Home](/)
- [Project Contribution Workflow](https://github.com/cita-777/metapi/blob/main/CONTRIBUTING.md)
- [Release notes (GitHub Releases)](https://github.com/cita-777/metapi/releases)
- [Security Policy](https://github.com/cita-777/metapi/blob/main/SECURITY.md)
- [Code of Conduct](https://github.com/cita-777/metapi/blob/main/CODE_OF_CONDUCT.md)
