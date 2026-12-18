# v2g Storybook 布局检查

在仓库根目录使用 Node 26.15.0。浏览器和布局单测独立于默认 `npm test`，不需要启动后端或单独启动 Storybook。仅使用 stories 中的合成数据。

```sh
fnm exec --using=v26.15.0 npm ci
fnm exec --using=v26.15.0 npm exec -- playwright install --only-shell chromium
fnm exec --using=v26.15.0 npm run test:storybook
```

`test:storybook:unit` 单独运行纯函数和 jsdom 测试。`test:storybook` 先执行这些测试，再由 addon-vitest 发现并挂载 stories。各 Chromium 实例通过插件的 globals 切换视口与主题。报告核对实际渲染的尺寸、主题、配色和样本数。默认矩阵使用桌面 1280×900、手机 375×812，各测亮暗两种模式。四套配色共用布局，默认抽查 mono，避免一次渲染 16 组。可用下面的命令换一套配色对照同一基线，支持 mono、pastel、ocean、sage。

```sh
STORYBOOK_PALETTE=ocean fnm exec --using=v26.15.0 npm run test:storybook
```

## 规则和测量边界

- `text-overflow` 检查可见文字最近的 HTML 布局盒。只有 `scrollWidth > clientWidth + 1` 才报告。省略号样式还需有包含完整文本的 title、显式无障碍名称或关联 tooltip 才能豁免。仅悬停后才插入 DOM 的提示可能需要人工核对。
- `overlap` 比较同一内容区域内的文字行框与交互控件边框，按祖先的 overflow 裁剪。两轴交集都大于 1 CSS px 才报告，避免亚像素取整和相邻边框触碰带来的误报。忽略控件自身标签，同一对元素只报一次。框相交不一定意味着实际字形被覆盖。
- `page-overflow` 仅在手机上比较根元素 scrollWidth 与 innerWidth，超出 1px 也报告。表格自己的滚动条不算页面横滚。

等待异步 fixture 渲染。路由编辑器打开时测量活动抽屉，忽略遮罩后的页面元素，页面宽度仍取整页。跳过 Motion 动画，结束有限 CSS 动画。Chromium 禁用 WebGL，使用 Liquid Charts 的平面渲染，保留 DOM 标签。检查不包含画布内部图形、交互后的浮层、逐像素比较或色彩对比度。

## 处理报告

独立的 `storybook-invariants.yml` 在 Web PR 上运行，使用 macOS 系统字体栈，报告保留 7 天。字体、浏览器版本或 DOM 结构的变化可能改变结果。参照 `tmp/storybook-invariants.json` 的 samples、violations、added、removed 定位。每个 story 桌面执行两条规则，手机执行三条。

`invariants-baseline.json` 每行记录一处存量违规。按 story id、视口、主题、规则与元素路径比较，数值只写报告。新增违规和已消失的旧记录都会导致命令失败。修复 UI 后运行以下命令，只删除已消失的记录，并复核差异。

```sh
fnm exec --using=v26.15.0 npm run test:storybook:write
git diff -- src/web/v2g/.storybook/invariants-baseline.json
```

新增违规、矩阵不完整、渲染出错或非默认配色时不写基线。若整条 story 已删除或更名，需人工核对已失效的对应记录。不能用写入命令接纳新问题。
