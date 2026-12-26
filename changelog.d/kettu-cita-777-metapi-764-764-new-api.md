### 修复

- 使用 AnyRouter 站点级访问令牌时，签到前会核对绑定账号和当天状态，避免重复提交，并按站点回执正确显示奖励。感谢 [@biwin-wangli](https://github.com/cita-777/metapi/pull/759) 提供改进。
- 减少验证 AnyRouter 站点级访问令牌时的重复请求，更换令牌时以站点确认的用户 ID 为准。
