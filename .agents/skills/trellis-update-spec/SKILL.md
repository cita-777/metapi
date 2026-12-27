---
name: trellis-update-spec
description: "Keeps .trellis/spec/ accurate and short. Use when a change made an existing spec statement wrong, or when a decision or pitfall came up that a maintainer could not recover from the code."
---

# 更新工程说明

`.trellis/spec/` 会被反复读进上下文，每多一段都有成本，过期的内容会误导人。默认不改。

## 先判断要不要写

问一句：**没有这段话，维护者会做错什么？** 答不上来就不写。

值得写的：

- 决定和理由，尤其是代码看起来可以更简单、但有原因不能那样做的地方。
- 跨模块的约束，只看其中一处看不出来。
- 从代码里很难发现的坑，例如上游的反常行为、方言差异。

不写的：

- 函数签名、字段清单、错误矩阵、超时数值、行号、测试文件名和流程复述。需要指路时，链接到文件即可。
- 能用类型、漂移检查或测试拦住的规则。直接加检查，让报错信息说明该怎么做。
- 只影响一处的原因，写成那段代码的注释。
- PR 摘要、排查过程和“本次改动了什么”。

## 怎么写

1. 读完目标文档，找到讲同一件事的段落。
2. 改写或删除原文，不在后面追加。新决定推翻旧决定时，只留下新的。
3. 用一两句话写清约束和违反后的后果。没有合适的位置时，先想想它是否属于某个已有领域，再考虑新建文档。
4. 新建、改名或删除文档时，更新同一层的 `index.md` 和根目录 `AGENTS.md` 的“先读什么”。
