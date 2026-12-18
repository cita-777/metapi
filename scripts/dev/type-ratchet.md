# 服务端 noImplicitAny 基线

`fnm exec --using=v25.9.0 npm run typecheck:server` 和 `fnm exec --using=v25.9.0 npm run types:ratchet` 运行同一个脚本。CI 通过 `npm run typecheck` 执行这项检查。`build:server` 仍按磁盘上的 `tsconfig.server.json` 编译和输出文件。

脚本读取服务端配置，在内存中启用 `noEmit` 和 `noImplicitAny`，只创建一个 TypeScript Program。配置、语法、类型、声明等诊断只要不在已验证的隐式 any 错误码集合内，就会按 tsc 格式报告并停止，`--write` 也不会写入。

## 日常处理

`type-baseline.json` 的 `noImplicitAny` 以仓库相对路径为键，用 `/` 分隔并按路径排序。每个文件独立比较，新文件的初始计数为 0。

- 相等时通过。基线只记数量，同一文件内一增一减可以抵消。
- 增加时失败，输出超额文件的全部隐式 any 诊断，包含行、列、错误码和消息。请修复新增项。确需调高只能手改基线，在评审中说明理由。
- 降低或删除文件时也会失败。运行 `fnm exec --using=v25.9.0 npm run types:ratchet -- --write`，将基线变更和代码一起提交。写入只会降低已有计数或删除归零的条目。如果同时有增加的文件，仍会失败，不会为它们增加额度。
- 全部清零时，`--write` 会移除基线中的 `noImplicitAny`。按提示将 `tsconfig.server.json` 的 `noImplicitAny` 改为 `true`，再跑一次检查。开启后，即使还留着旧基线，所有隐式 any 也会直接报错。

## 升级 TypeScript 时

检查 `node_modules/typescript/lib/typescript.js` 中受 `noImplicitAny` 控制的诊断报告点。用 `fnm exec --using=v25.9.0 npm test -- scripts/dev/type-ratchet.test.ts --maxWorkers=2` 跑开关对照，按需补充能触发新码的样例，再更新 `IMPLICIT_ANY_DIAGNOSTIC_CODES`。只纳入开启后才出现的 7xxx 主错误码。例如 TS7014 在关闭时也会报告，TS7054 是 TS7053 的附加说明，均不单独计数。

单次检查使用开启选项后的类型推断。部分表达式的推断会随开关改变，例如启用 `strictNullChecks` 时的空数组 `const xs = []; xs.push(1)`。若要验证原配置的编译结果，请运行 `fnm exec --using=v25.9.0 npm run build:server`。
