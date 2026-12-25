/** New API 的面板访问令牌：`nap_` 加 43 位 base62。只能调用面板接口，不能用来调用模型。 */
export function isNewApiAccessToken(value) {
  return /^nap_[0-9A-Za-z]{43}$/.test((value ?? '').trim());
}
