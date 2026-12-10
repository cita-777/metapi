# FAQ / Tutorial Contribution Guidelines {#faq-教程贡献规范}

> Goal: enable anyone to submit reusable, searchable, and maintainable practical experience content, so it is not lost through word of mouth.

## Scope {#适用范围}

- FAQ (common questions and error handling)
- Tutorials (from 0 to 1, advanced techniques, integration examples)
- Operations experience (troubleshooting, monitoring, upgrades, rollbacks)

## FAQ Template {#faq-模板}

Copy the following structure to submit:

```md
## 问题标题（简短、可搜索）

### 现象
- 具体报错信息：
- 出现场景：

### 根因
- 触发原因 1
- 触发原因 2

### 解决步骤
1. 步骤一
2. 步骤二
3. 验证结果

### 预防建议
- 建议一
- 建议二
```

## Tutorial Template {#教程模板}

Copy the following structure to submit:

```md
# 教程标题

## 适用人群
- 新手 / 运维 / 集成开发者

## 前置条件
- 条件一
- 条件二

## 操作步骤
1. ...
2. ...
3. ...

## 验证方式
- 成功标准 1
- 成功标准 2

## 常见坑位
- 坑位 1 与规避方式
- 坑位 2 与规避方式
```

## Naming and Archiving Recommendations {#命名与归档建议}

- Append all FAQs to [`/docs/faq.md`](../faq.md)
- For tutorials, it is recommended to create a new `docs/community/tutorial-<topic>.md`
- Use lowercase English and `-` for file names, for example: `tutorial-openwebui.md`

## Submission Requirements {#提交要求}

- Searchable title: include keywords (platform name, error code, feature name)
- Reproducible steps: avoid descriptions such as `试一下`, `差不多`
- Explicit version: state the applicable version and deployment method
- Verifiable result: provide success criteria

## Maintenance Principles {#维护原则}

- Mark outdated content with `已失效` and provide an alternative
- Merge similar questions to avoid FAQ bloat and duplication
- First provide the shortest fix path, then add an explanation of the underlying principles
