### 修复

- 修复 Responses、Messages 和 Gemini 流式请求转换为 Chat Completions 时，部分上游因没有收到用量选项而不返回用量的问题
- 修复 Responses 请求转到部分 Chat 兼容接口时因携带 `include` 被拒绝的问题
