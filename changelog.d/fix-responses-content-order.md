### 修复

- 将 Responses 回复转为 Messages 或 Gemini 时，上游在最后一帧集中返回的正文和工具调用会按原顺序显示。Messages 能保留随后补发的工具名和并行调用的参数。Chat 和 Gemini 收到上游重复发来的完成快照时，不再重复显示同一段正文。
