# V2g 管理端

- 改界面前先读 [README.md](README.md) 和仓库根目录的 [design.md](../../../design.md)，核对当前组件和样式。
- 优先复用 [components/ui](src/components/ui/) 的按钮、菜单、选择器和浮层等交互原语，跨页面的导航、主题选择等用 [components/shared](src/components/shared/)。
- 按[测试写法](../../../AGENTS.md#测试写法)断言用户可见的文本、角色和可用状态。
- [交付验收](../../../CONTRIBUTING.md#界面设计与组件复用)和[截图](../../../AGENTS.md#pr-与分支)只用合成数据，覆盖有数据的列表和长文本等场景。另做本地排查时，真实数据库仅使用脱敏副本，副本、相关截图和报告只放在本地临时目录，不入库。
