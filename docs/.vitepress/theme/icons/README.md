# 客户端品牌图标

官网架构图使用 [LobeHub Icons](https://github.com/lobehub/lobe-icons) 收录的品牌 SVG，固定来源提交为 `5034719d101444e1e5931831bdc1a858c9111f8a`。这些文件保留上游的路径、比例和颜色，通过 Vite 本地打包；不依赖运行时 CDN，也不加载外部 SVG 内容。

| 本地文件 | GitHub 来源 | 呈现 |
| --- | --- | --- |
| `claude-code.svg` | [claudecode-color.svg](https://github.com/lobehub/lobe-icons/blob/5034719d101444e1e5931831bdc1a858c9111f8a/packages/static-svg/icons/claudecode-color.svg) | Claude Code 橙色像素角色 |
| `codex.svg` | [codex.svg](https://github.com/lobehub/lobe-icons/blob/5034719d101444e1e5931831bdc1a858c9111f8a/packages/static-svg/icons/codex.svg) | Codex 结形终端标志 |
| `cursor.svg` | [cursor.svg](https://github.com/lobehub/lobe-icons/blob/5034719d101444e1e5931831bdc1a858c9111f8a/packages/static-svg/icons/cursor.svg) | Cursor 立体标志 |
| `open-webui.svg` | [openwebui.svg](https://github.com/lobehub/lobe-icons/blob/5034719d101444e1e5931831bdc1a858c9111f8a/packages/static-svg/icons/openwebui.svg) | Open WebUI 标志 |

上游 MIT 许可证随文件保存在 [lobe-icons.LICENSE](./lobe-icons.LICENSE)。品牌名称和标志用于说明兼容的客户端，相关商标归各自权利人所有。

`GatewayArchitecture.vue` 以装饰性 `<img>` 显示图标，链接中的应用名称提供可访问名称。深色主题只反转三个单色标志，保留 Claude Code 的品牌橙色。更新资源时保持 SVG 路径不变形，并检查桌面、手机及深浅主题。
