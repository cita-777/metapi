# URL 规范化契约

## 1. Scope / Trigger

修改主站点或 API endpoint URL 规范化、共享尾部斜杠处理时遵守本契约。

## 2. Signatures

`stripTrailingSlashes(value: string): string` 由 `src/shared/urlNormalization.js` 唯一实现；服务端旧路径只 re-export，shared 不依赖 server。

## 3. Contracts

从尾部线性扫描，最多执行一次 slice。全斜杠串返回空串；调用方按自身 URL 语义恢复根路径 `/`。内部斜杠、query/hash、Unicode 不在此 helper 中更改。不得用未锚定的 `/\/+$/` 正则处理不受信任输入，或循环创建更短字符串。

## 4. Validation & Error Matrix

空串保持空；无尾斜杠保持原值；尾斜杠全部移除；非法 URL 由调用方原有 URL parser 拒绝，helper 不掩盖错误。

## 5. Good / Base / Bad Cases

Good：十万斜杠后接非斜杠字符仍线性完成。Base：`https://example.com///` 规范为 `https://example.com`。Bad：为每个字符从头重试正则，导致服务进程被长输入阻塞。

## 6. Tests Required

`urlNormalization.test.ts`、`sitePrimaryUrl.test.ts` 与 `siteApiEndpointService.test.ts` 覆盖正常地址、十万字符输入、纯根路径及 query/hash。`urlNormalization.architecture.test.ts` 检查 `src/` 下非测试源码中没有重新引入 `/\/+$/` 这一字面写法。构建后实际导入 server helper，验证 shared JS 被既有资源复制流程带入 dist。

## 7. Wrong vs Correct

Wrong：多个层分别使用 `value.replace(/\/+$/, '')`。Correct：共享线性 helper，路由与站点服务只组合已有规范化契约。
