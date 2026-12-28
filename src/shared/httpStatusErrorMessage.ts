/** 按 HTTP 状态码给出简洁中文说明，供请求层和状态码报错共用。 */
export function httpStatusErrorMessage(status: number): string {
  switch (status) {
    case 400:
      return '请求参数无效（HTTP 400）';
    case 401:
      return '身份验证未通过（HTTP 401），请检查凭据';
    case 402:
      return '账户余额或额度不足（HTTP 402）';
    case 403:
      return '没有访问权限（HTTP 403）';
    case 404:
      return '请求的资源不存在（HTTP 404）';
    case 405:
      return '请求方式不被允许（HTTP 405）';
    case 408:
      return '请求超时（HTTP 408），请稍后重试';
    case 409:
      return '请求冲突（HTTP 409），请刷新后重试';
    case 413:
      return '请求内容过大（HTTP 413）';
    case 415:
      return '不支持的请求内容类型（HTTP 415）';
    case 422:
      return '提交的参数格式有误（HTTP 422）';
    case 429:
      return '请求过于频繁（HTTP 429），请稍后重试';
    case 500:
      return '服务器内部错误（HTTP 500），请稍后重试';
    case 502:
      return '服务暂时不可用（HTTP 502），请稍后重试';
    case 503:
      return '服务暂时不可用（HTTP 503），请稍后重试';
    case 504:
      return '网关响应超时（HTTP 504），请稍后重试';
    default:
      return status >= 500
        ? `服务暂时异常（HTTP ${status}），请稍后重试`
        : `请求失败（HTTP ${status}）`;
  }
}
