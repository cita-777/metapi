// 默认版本与已核对的官方稳定版一致：
// https://github.com/openai/codex/releases/tag/rust-v0.174.0
// 转发、模型目录和额度读取共用该身份，避免旧版本标识触发新模型的最低版本限制。
export const CODEX_CLIENT_VERSION = '0.174.0';
export const CODEX_DEFAULT_USER_AGENT = `codex_cli_rs/${CODEX_CLIENT_VERSION} (Mac OS 26.0.1; arm64) Apple_Terminal/464`;
