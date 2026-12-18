# 文档语言与存放位置

| 要写的内容 | 规则与依据 |
| --- | --- |
| 工程规范、开发文档和维护说明 | 默认使用简体中文。命令、路径、代码符号、配置字段与第三方名称保留原文（`AGENTS.md:81`）。例如写“执行 `npm run repo:drift-check` 检查共享边界”，脚本名与 `package.json:59` 一致。 |
| 仓库首页 | 根目录 `README.md` 默认英文，中文版为 `README_CN.md`（`AGENTS.md:80`）。 |
| 双语官网 | 中文源文档在 `docs/`，英文源文档在 `docs/en/`。中文路由生成页不作为源文档提交，保留已有索引例外（`.trellis/spec/frontend/brand-presentation.md:90`、`.trellis/spec/frontend/brand-presentation.md:91`、`.gitignore:36`）。 |
| 本地计划 | 放在 `docs/plans/`，不作为发布文档（`AGENTS.md:86`、`.gitignore:32`）。 |
