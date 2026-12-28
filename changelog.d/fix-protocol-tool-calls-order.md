### 修复

- 修复工具调用参数丢失或重复拼接的问题。Claude Code 可以收到完整的工具参数，Responses 流保留原调用 ID，Gemini 并行调用和无参数工具也能分别解析。
- 修复工具前后的正文被合并或顺序错乱的问题。Responses、Messages 和 Gemini 会保留工具在正文中的位置。
- 修复部分 Responses 流在结束时重复输出正文，或在报错时丢失已收到内容的问题。
