import type { Language } from '../i18n.js';

export interface LocalizedError {
  /** 展示给用户的提示文案。 */
  text: string;
  /** 中文说明没有包含原文的全部信息时保留原文，用于“查看原文”；其余情况为 null。 */
  detail: string | null;
}

export interface ErrorLocalizationOptions {
  language: Language;
  translate?: (text: string) => string;
  /** 可选 HTTP 状态码（如 ApiError.status 或代理日志的 httpStatus）。 */
  status?: number | null;
}

export const NETWORK_ERROR_MESSAGE = '连不上 Metapi，请检查网络或确认服务正在运行';
export const ZOD_RESPONSE_ERROR_MESSAGE = '服务器返回的数据格式不正确，请刷新页面或检查服务版本';
export const ZOD_INPUT_ERROR_MESSAGE = '提交的数据格式有误，请检查填写的内容';

const HAS_HAN_RE = /[\u3400-\u9fff]/;
const UPSTREAM_TAG_RE = /^\[upstream:[^\]]*\]\s*/i;
/** 代理自己加的英文外壳，后面的原因可能是中文。 */
const UPSTREAM_WRAPPER_RE = /^(?:Upstream\s+returned\s+HTTP\s+\d{3}|Upstream\s+request\s+failed|No\s+available\s+channels)\b/i;
const ERROR_CLASS_PREFIX_RE =
  /^(?:TypeError|SyntaxError|FetchError|RangeError|ReferenceError|DOMException|AbortError|TimeoutError|Error):\s*(.+)$/i;
const BROWSER_FETCH_ERROR_RE =
  /^(?:Failed to fetch|NetworkError when attempting to fetch resource\.?|Load failed|The Internet connection appears to be offline\.?)$/i;
const PROPER_NOUN_RE =
  /^(?:API Key|OAuth(?:\s+2(?:\.0)?)?|New API|One API|OneHub|DoneHub|Veloera|AnyRouter|Sub2API|Claude Code|OpenAI Chat|OpenAI Responses|Anthropic Messages|Gemini CLI|CLIProxyAPI|All API Hub|Session\s*\/\s*Cookie|Chat ID)$/i;
const ERROR_VERB_RE =
  /\b(?:failed|fail|error|invalid|unable|cannot|can't|could not|couldn't|missing|denied|rejected|exceeded|timeout|timed out|not found|unauthorized|forbidden|unavailable|expired|revoked|blocked|refused|reset|closed|aborted|cancelled|canceled|bad|unknown|unsupported|unexpected|too many|insufficient|overloaded)\b/i;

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

function validHttpStatus(value: unknown): number | null {
  return typeof value === 'number' && Number.isInteger(value) && value >= 100 && value <= 599
    ? value
    : null;
}

function extractStatus(input: unknown, explicitStatus?: number | null): number | null {
  const explicit = validHttpStatus(explicitStatus);
  if (explicit !== null) return explicit;
  if (input && typeof input === 'object' && 'status' in input) {
    return validHttpStatus((input as { status?: unknown }).status);
  }
  return null;
}

function extractStatusFromText(text: string): number | null {
  const match = /\b(?:HTTP\s*|status(?:\s+code)?\s*[:=]?\s*)([45]\d{2})\b/i.exec(text);
  return match ? validHttpStatus(Number(match[1])) : null;
}

function isZodErrorObject(input: unknown): boolean {
  return input instanceof Error && input.name === 'ZodError';
}

function looksLikeZodIssuesJson(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed.startsWith('[{') || !trimmed.endsWith('}]')) return false;
  return /"code"\s*:\s*"(?:invalid_type|invalid_value|invalid_format|too_small|too_big|unrecognized_keys|custom)"/.test(trimmed);
}

function extractDuration(text: string): string | null {
  const match = /\b(?:after|of|exceeded)\s+(\d+(?:\.\d+)?)\s*(ms|milliseconds?|s|sec|seconds?)\b/i.exec(text)
    ?? /\((\d+(?:\.\d+)?)\s*(ms|s)\)/i.exec(text);
  if (!match) return null;
  const amount = Number(match[1]);
  if (!Number.isFinite(amount) || amount <= 0) return null;
  const unit = match[2]!.toLowerCase();
  if (unit.startsWith('ms') || unit.startsWith('milli')) {
    if (amount >= 1000 && amount % 1000 === 0) return `${amount / 1000}s`;
    return `${Math.round(amount)}ms`;
  }
  return `${Number.isInteger(amount) ? amount : Number(amount.toFixed(1))}s`;
}

function formatUnrecognized(status: number | null, omitStatusSuffix: boolean): string {
  if (status !== null && !omitStatusSuffix) {
    return `站点返回了无法识别的错误（HTTP ${status}）`;
  }
  return '站点返回了无法识别的错误';
}

/** 拼接各段时使用。`unknown` 表示这一段没有对应的中文说明。 */
type LocalizedSegment = LocalizedError & { unknown?: boolean };

/** 比常见的短句长，说明原文还带着模型名、用户组、额度等细节。 */
const DETAILED_ERROR_LENGTH = 48;

/** 程序日志的条目开头：“账号 @ 站点: ”或“模型=x, 原因=”，后面才是原因。 */
const LOG_RECORD_RE = /^([^\n]{1,120}? @ (?:[^:：\n(（]|[(（][^:：\n()（）]*[)）]){1,80}:\s+|模型=[^\n]{1,200}?, 原因=)([\s\S]+)$/;

type MatchContext = {
  status: number | null;
  omitStatusSuffix: boolean;
  isUpstreamContext: boolean;
};

/** 匹配明确边界的英文错误模式，不做逐词替换。未命中返回 null。 */
function matchKnownEnglishError(text: string, ctx: MatchContext): string | null {
  const trimmed = text.trim();
  if (!trimmed) return null;

  // 1. 浏览器断网 / 连不上当前服务（仅非上游上下文）
  if (!ctx.isUpstreamContext && BROWSER_FETCH_ERROR_RE.test(trimmed)) {
    return NETWORK_ERROR_MESSAGE;
  }

  // 2. JSON 解析错误（各浏览器及 Node/V8 常见语法错误）
  if (
    /^(?:Unexpected token\b|Unexpected end of JSON input|Unexpected non-whitespace character after JSON|Expected (?:property name|','|'}'|']'|double-quoted property name).*JSON|JSON\.parse:|Unterminated string in JSON|Invalid JSON\b)/i.test(trimmed) ||
    /\b(?:Unexpected token .+? in JSON|is not valid JSON|Unexpected end of JSON input|JSON\.parse:)\b/i.test(trimmed)
  ) {
    return '返回内容不是有效的 JSON，请检查站点地址或接口是否正常';
  }

  if (/\bcloudflare tunnel error\b/i.test(trimmed)) {
    return '站点的 Cloudflare 隧道没有连通，请稍后重试或联系站点';
  }

  // 3. TLS / SSL 证书错误
  if (/\bCERT_HAS_EXPIRED\b|\bcertificate has expired\b/i.test(trimmed)) {
    return '站点 SSL 证书已过期，无法建立安全连接';
  }
  if (/\b(?:DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN)\b|\bself[- ]signed certificate\b/i.test(trimmed)) {
    return '站点使用了不受信任的自签名证书';
  }
  if (/\bERR_TLS_CERT_ALTNAME_INVALID\b|\bhostname\/ip does not match certificate\b/i.test(trimmed)) {
    return '站点 SSL 证书与域名不匹配';
  }
  if (
    /\b(?:UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT(?:_LOCALLY)?|ERR_SSL_[A-Z0-9_]+|ERR_TLS_[A-Z0-9_]+)\b/.test(trimmed) ||
    /\b(?:unable to verify (?:the )?(?:first|leaf) certificate|unable to get local issuer certificate|ssl(?:\/tls)? certificate|tls handshake (?:failed|error)|ssl error|wrong version number)\b/i.test(trimmed)
  ) {
    return '站点 SSL 证书验证失败，请检查地址或 HTTPS 配置';
  }

  // 4. Node / 系统网络与 DNS 错误码（放在 fetch failed 之前，优先保留具体原因）
  if (/\bECONNREFUSED\b/.test(trimmed)) {
    return '连接被拒绝（ECONNREFUSED），请检查目标服务是否运行或代理设置';
  }
  if (/\bECONNRESET\b/.test(trimmed)) {
    return '连接被对方中断（ECONNRESET），请稍后重试或检查代理设置';
  }
  if (/\bENOTFOUND\b/.test(trimmed)) {
    return '无法解析域名（ENOTFOUND），请检查地址拼写或 DNS 设置';
  }
  if (/\bEAI_AGAIN\b/.test(trimmed)) {
    return 'DNS 解析暂时失败（EAI_AGAIN），请检查网络后重试';
  }
  if (/\b(?:EHOSTUNREACH|ENETUNREACH)\b/.test(trimmed)) {
    return '网络不可达，请检查网络连接或代理设置';
  }
  if (/\b(?:EPIPE|ECONNABORTED)\b/.test(trimmed)) {
    return '连接异常断开，请稍后重试';
  }
  if (/\b(?:socket hang up|UND_ERR_SOCKET|other side closed|premature close)\b/i.test(trimmed)) {
    return '连接意外中断，请稍后重试或检查代理设置';
  }

  // 5. ETIMEDOUT 与各类 timeout
  if (/\bETIMEDOUT\b/.test(trimmed)) {
    const duration = extractDuration(trimmed);
    return duration
      ? `连接超时（ETIMEDOUT，${duration}），请检查网络或代理设置`
      : '连接超时（ETIMEDOUT），请检查网络或代理设置';
  }
  if (
    /\b(?:UND_ERR_CONNECT_TIMEOUT|UND_ERR_HEADERS_TIMEOUT|UND_ERR_BODY_TIMEOUT)\b/.test(trimmed) ||
    /\b(?:request|connection|connect|headers?|body|socket|upstream|gateway|read|response|operation)\s+timed?\s*out\b/i.test(trimmed) ||
    /\btimeout(?:\s+of\s+\d+(?:\.\d+)?\s*(?:ms|s))?\s+exceeded\b/i.test(trimmed) ||
    /\b(?:timed?\s+out\s+after|the operation timed out|connection timed out|gateway time-?out)\b/i.test(trimmed) ||
    /^(?:request\s+|connection\s+|gateway\s+)?time-?out\.?$/i.test(trimmed)
  ) {
    const duration = extractDuration(trimmed);
    return duration
      ? `请求超时（${duration}），请稍后重试或检查网络`
      : '请求超时，请稍后重试或检查网络';
  }

  // 6. 请求中止 / 取消
  if (
    /^(?:this operation was aborted|the user aborted a request|request (?:was )?(?:aborted|cancelled|canceled)|operation (?:was )?(?:aborted|cancelled|canceled)|aborted|cancelled|canceled)\.?$/i.test(trimmed) ||
    /\b(?:the operation was aborted|signal is aborted)\b/i.test(trimmed)
  ) {
    return '请求已取消';
  }

  // 7. fetch failed（包含上游/代理层网络错误）
  if (
    /^(?:fetch failed|failed to fetch|load failed)\.?$/i.test(trimmed) ||
    /\bfetch failed\b/i.test(trimmed) ||
    /^request to \S+ failed\b/i.test(trimmed)
  ) {
    return '网络连接失败，请检查目标地址、网络或代理设置';
  }

  // 8. 认证 / 凭据错误
  if (
    /\b(?:invalid\s+api\s+key|incorrect\s+api\s+key|api\s+key\s+(?:is\s+)?(?:invalid|incorrect|expired|revoked|missing|not found)|invalid\s+x-api-key)\b/i.test(trimmed)
  ) {
    return 'API Key 无效或已失效，请检查凭据';
  }
  if (
    /\b(?:invalid\s+(?:access\s+)?token|token\s+(?:is\s+)?(?:invalid|expired|revoked|missing)|expired\s+token|authentication\s+(?:failed|error|required)|invalid\s+credentials|invalid\s+authorization|missing\s+authorization\s+header|session\s+expired)\b/i.test(trimmed)
  ) {
    return '凭据无效或已过期，请更新凭据或重新登录';
  }
  if (/^(?:401\s+)?unauthorized(?:\s+access)?\.?$/i.test(trimmed) || /\bunauthorized\b/i.test(trimmed)) {
    return '身份验证未通过，请检查凭据';
  }

  // 9. 权限不足
  if (
    /^(?:403\s+)?(?:forbidden|access\s+denied|permission\s+denied)\.?$/i.test(trimmed) ||
    /\b(?:access\s+denied|permission\s+denied|insufficient\s+permissions?|not\s+authorized)\b/i.test(trimmed) ||
    /\bforbidden\b/i.test(trimmed)
  ) {
    return '没有访问权限，请检查账号或凭据权限';
  }

  // 10. 额度 / 余额不足
  if (
    /\b(?:insufficient\s+(?:quota|balance|credits?|funds?)|quota\s+exceeded|exceeded\s+your\s+current\s+quota|out\s+of\s+(?:quota|credits?|balance)|balance\s+(?:is\s+)?(?:insufficient|too\s+low|exhausted|depleted)|not\s+enough\s+(?:quota|credits?|balance)|billing\s+hard\s+limit|credit\s+balance\s+is\s+too\s+low|payment\s+required)\b/i.test(trimmed)
  ) {
    return '账户余额或额度不足，请检查站点余额';
  }

  // 11. 限流 / 频率超限
  if (
    /\b(?:rate[- ]limit(?:ed|\s+exceeded|\s+reached)?|too\s+many\s+requests|requests?\s+per\s+(?:minute|second|day)\s+limit|throttl(?:ed|ing)|rpm\s+limit|tpm\s+limit|qps\s+limit)\b/i.test(trimmed)
  ) {
    return '请求过于频繁，触发限流，请稍后重试';
  }

  // 12. 模型不存在（必须在通用 not found 之前）
  const namedModel = /\b(?:the\s+)?model\s+[`'"\[]?([A-Za-z0-9._:/@-]+)[`'"\]]?\s+(?:does\s+not\s+exist|was\s+not\s+found|is\s+not\s+found|not\s+found|is\s+not\s+available|is\s+not\s+supported)\b/i.exec(trimmed);
  if (namedModel?.[1]) {
    return `上游不支持或未找到模型 ${namedModel[1]}`;
  }
  if (
    /\b(?:model\s+not\s+found|unknown\s+model|unsupported\s+model|no\s+such\s+model|does\s+not\s+exist\s+or\s+you\s+do\s+not\s+have\s+access\s+to\s+it)\b/i.test(trimmed)
  ) {
    return '上游不支持或未找到请求的模型';
  }

  // 13. 特定实体或资源不存在
  if (/^account\s+not\s+found\.?$/i.test(trimmed)) return '没有找到这个连接，请刷新页面';
  if (/^site\s+not\s+found\.?$/i.test(trimmed)) return '没有找到这个站点，请刷新页面';
  if (/^route\s+not\s+found\.?$/i.test(trimmed)) return '路由不存在，请刷新页面';
  if (/^channel\s+not\s+found\.?$/i.test(trimmed)) return '通道不存在，请刷新页面';
  if (/^token\s+not\s+found\.?$/i.test(trimmed)) return '没有找到这个令牌，请刷新页面';
  if (
    /^(?:404\s+)?(?:not\s+found|page\s+not\s+found|resource\s+not\s+found|endpoint\s+not\s+found|no\s+route\s+matched)\.?$/i.test(trimmed) ||
    /\b(?:endpoint|resource|path|url)\s+(?:was\s+)?not\s+found\b/i.test(trimmed)
  ) {
    return '请求的接口或资源不存在，请检查站点地址';
  }

  // 14. 5xx 网关与服务端错误
  if (/^(?:502\s+)?bad\s+gateway\.?$/i.test(trimmed) || /\bbad\s+gateway\b/i.test(trimmed)) {
    return ctx.omitStatusSuffix ? '上游网关错误，请稍后重试' : '上游网关错误（HTTP 502），请稍后重试';
  }
  if (
    /^(?:503\s+)?service\s+(?:temporarily\s+)?unavailable\.?$/i.test(trimmed) ||
    /\bservice\s+(?:temporarily\s+)?unavailable\b/i.test(trimmed)
  ) {
    return '上游服务暂时不可用，请稍后重试';
  }
  if (
    /^(?:500\s+)?internal\s+server\s+error\.?$/i.test(trimmed) ||
    /\binternal\s+server\s+error\b/i.test(trimmed)
  ) {
    return '上游服务器内部错误，请稍后重试';
  }

  // 15. 其他常见简短 HTTP / 业务英文提示
  if (/^(?:400\s+)?bad\s+request\.?$/i.test(trimmed)) return '请求参数无效';
  if (/^invalid\s+action\.?$/i.test(trimmed)) return '不支持的操作';
  if (/^check-?in\s+failed\.?$/i.test(trimmed)) return '签到失败';
  if (/^(?:405\s+)?method\s+not\s+allowed\.?$/i.test(trimmed)) return '请求方式不被允许';
  if (/^(?:413\s+)?(?:payload|request\s+entity)\s+too\s+large\.?$/i.test(trimmed)) return '请求内容过大';

  // 16. 只有状态码的 “HTTP 403” / “Request failed with status code 502”
  const statusOnly =
    /^(?:(?:Request failed with(?:\s+status(?:\s+code)?)?|Response\s+status|Status(?:\s+code)?)\s+)?(?:HTTP\s*)?([45]\d{2})\.?$/i.exec(trimmed);
  if (statusOnly) {
    return httpStatusErrorMessage(Number(statusOnly[1]));
  }

  return null;
}

/**
 * 判断纯非汉字文本是否属于“不认识的英文报错”，避免把站点名、模型名、连接名、URL、错误代码误判为英文报错。
 * 规则：不含空格的标识符一律原样保留；专有名词、纯数值/时间/状态码不误判；含两个及以上英文词的报错句子才判定为不认识的英文。
 */
function isUnrecognizedEnglishError(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed || HAS_HAN_RE.test(trimmed)) return false;
  if (!/\s/.test(trimmed)) return false;
  if (PROPER_NOUN_RE.test(trimmed)) return false;
  if (/^(?:HTTP\s*\d{3}|v?\d+(?:\.\d+)*|\d+\s*(?:ms|s|kb|mb|gb)|[\d:.,/\s-]+)$/i.test(trimmed)) {
    return false;
  }
  const words = trimmed.match(/[A-Za-z]{2,}/g) ?? [];
  return words.length >= 2;
}

function localizePureEnglishSegment(text: string, rawForDetail: string, ctx: MatchContext): LocalizedSegment {
  const trimmed = text.trim();
  if (!trimmed) return { text: '', detail: null };

  // 去掉代理内部标记（如 [upstream:/v1/chat]）
  const cleaned = trimmed.replace(UPSTREAM_TAG_RE, '').trim();
  if (!cleaned) return { text: '', detail: null };

  // No available channels
  if (/^No\s+available\s+channels(?:\s+for\s+.+)?$/i.test(cleaned)) {
    return { text: '这个模型现在没有可用的通道', detail: null };
  }

  // Upstream returned HTTP N(: ...)
  const upstreamHttp = /^Upstream\s+returned\s+HTTP\s+(\d{3})(?:\s*[:：-]\s*([\s\S]+))?$/i.exec(cleaned);
  if (upstreamHttp) {
    const code = Number(upstreamHttp[1]);
    const rest = upstreamHttp[2]?.trim();
    if (!rest) return { text: `上游返回 HTTP ${code}`, detail: null };
    const sub = localizeSegmentZh(rest, rawForDetail, {
      status: code,
      omitStatusSuffix: true,
      isUpstreamContext: true,
    });
    if (sub.unknown) {
      return { text: formatUnrecognized(code, ctx.omitStatusSuffix), detail: rawForDetail, unknown: true };
    }
    return { text: `上游返回 HTTP ${code}：${sub.text}`, detail: sub.detail };
  }

  // Upstream request failed(: ...)
  const upstreamFailed = /^Upstream\s+request\s+failed(?:\s*[:：-]\s*([\s\S]+))?$/i.exec(cleaned);
  if (upstreamFailed) {
    const rest = upstreamFailed[1]?.trim();
    if (!rest) return { text: '请求上游失败', detail: null };
    const sub = localizeSegmentZh(rest, rawForDetail, {
      status: ctx.status,
      omitStatusSuffix: ctx.omitStatusSuffix,
      isUpstreamContext: true,
    });
    if (sub.unknown) {
      return { text: formatUnrecognized(extractStatusFromText(cleaned) ?? ctx.status, ctx.omitStatusSuffix), detail: rawForDetail, unknown: true };
    }
    return { text: `请求上游失败：${sub.text}`, detail: sub.detail };
  }

  // HTTP 403: forbidden / Request failed with status code 502: Bad Gateway
  const httpWithRest =
    /^(?:Request\s+failed\s+with(?:\s+status(?:\s+code)?)?\s+)?HTTP\s*([45]\d{2})\s*[:：-]\s*([\s\S]+)$/i.exec(cleaned);
  if (httpWithRest) {
    const code = Number(httpWithRest[1]);
    const rest = httpWithRest[2]!.trim();
    const sub = localizeSegmentZh(rest, rawForDetail, {
      status: code,
      omitStatusSuffix: true,
      isUpstreamContext: true,
    });
    if (sub.unknown) {
      return { text: formatUnrecognized(code, ctx.omitStatusSuffix), detail: rawForDetail, unknown: true };
    }
    return {
      text: ctx.omitStatusSuffix ? sub.text : `HTTP ${code}：${sub.text}`,
      detail: sub.detail,
    };
  }

  // 去掉 Error: / TypeError: / SyntaxError: 等前缀后再匹配
  const classMatch = ERROR_CLASS_PREFIX_RE.exec(cleaned);
  const candidate = classMatch ? classMatch[1]!.trim() : cleaned;

  // 先识别 “#2: fetch failed”、“Key #1: Invalid API key”、“My Relay: ECONNREFUSED” 这类条目前缀，避免被整句匹配吞掉编号
  if (!classMatch && !/^JSON\.parse:/i.test(cleaned)) {
    const labelMatch = /^([^:：\n]{1,40})\s*:\s+([\s\S]+)$/.exec(cleaned);
    if (labelMatch) {
      const label = labelMatch[1]!.trim();
      const tail = labelMatch[2]!.trim();
      const isIdLabel = /^(?:#\d+|\d+|Key\s*#\d+)$/i.test(label) || (!/\s/.test(label) && !ERROR_VERB_RE.test(label));
      const tailKnown = matchKnownEnglishError(tail, { ...ctx, isUpstreamContext: true });
      const labelWords = label.split(/\s+/);
      const isShortNameLabel = labelWords.length <= 3 && !ERROR_VERB_RE.test(label);
      if (isIdLabel || (isShortNameLabel && tailKnown !== null)) {
        const sub = localizeSegmentZh(tail, rawForDetail, {
          status: extractStatusFromText(tail) ?? ctx.status,
          omitStatusSuffix: false,
          isUpstreamContext: true,
        });
        return {
          text: `${label}: ${sub.text}`,
          detail: sub.detail ? rawForDetail : null,
        };
      }
    }
  }

  const known = matchKnownEnglishError(candidate, ctx);
  if (known !== null) return { text: known, detail: candidate.length > DETAILED_ERROR_LENGTH ? rawForDetail : null };

  if (isUnrecognizedEnglishError(candidate)) {
    const status = extractStatusFromText(cleaned) ?? ctx.status;
    return { text: formatUnrecognized(status, ctx.omitStatusSuffix), detail: rawForDetail, unknown: true };
  }

  return { text: cleaned, detail: null };
}

function localizeSegmentZh(text: string, rawForDetail: string, ctx: MatchContext): LocalizedSegment {
  const trimmed = text.trim().replace(UPSTREAM_TAG_RE, '').trim();
  if (!trimmed) return { text: '', detail: null };

  if (looksLikeZodIssuesJson(trimmed)) {
    return { text: ZOD_INPUT_ERROR_MESSAGE, detail: null };
  }

  // 0. 程序日志的条目开头：“账号 @ 站点: 原因”、“模型=x, 原因=y”，名称原样保留，只处理后面的原因
  // 站点名里的括号必须成对，否则冒号属于“（HTTP 401: …）”这样的括号内原因
  const recordMatch = LOG_RECORD_RE.exec(trimmed);
  if (recordMatch) {
    const sub = localizeSegmentZh(recordMatch[2]!, rawForDetail, { ...ctx, isUpstreamContext: true });
    return { text: `${recordMatch[1]!}${sub.text}`, detail: sub.detail ? rawForDetail : null };
  }

  if (!HAS_HAN_RE.test(trimmed) || UPSTREAM_WRAPPER_RE.test(trimmed)) {
    return localizePureEnglishSegment(trimmed, rawForDetail, ctx);
  }

  // 1. 含句号的多句混合（如 “Upstream rejected。保留草稿后可重试。”）
  if (trimmed.includes('。')) {
    const parts = trimmed.split('。');
    let hasUnrecognized = false;
    const mapped = parts.map((part) => {
      if (!part.trim()) return part;
      const sub = localizeSegmentZh(part, rawForDetail, ctx);
      if (sub.detail !== null) hasUnrecognized = true;
      return sub.text;
    });
    return { text: mapped.join('。'), detail: hasUnrecognized ? rawForDetail : null };
  }

  // 2. 中文句尾带括号的英文原因（如 “Codex 模型获取失败（HTTP 403: forbidden）”），放在冒号拆分前避免把括号里的冒号拆断并吞掉右括号
  const parenMatch = /^(.+?[\u3400-\u9fff].*?)([（(])([^()（）]+)[）)]$/.exec(trimmed);
  if (parenMatch) {
    const head = parenMatch[1]!;
    const open = parenMatch[2]!;
    const close = open === '（' ? '）' : ')';
    const inner = parenMatch[3]!.trim();
    if (
      !/^HTTP\s*\d{3}$/i.test(inner) &&
      !/^\d+(?:\.\d+)?\s*(?:ms|s|sec)$/i.test(inner) &&
      !PROPER_NOUN_RE.test(inner)
    ) {
      const sub = localizeSegmentZh(inner, rawForDetail, {
        status: extractStatusFromText(inner) ?? ctx.status,
        omitStatusSuffix: false,
        isUpstreamContext: true,
      });
      if (sub.text !== inner || sub.detail !== null) {
        return {
          text: `${head}${open}${sub.text}${close}`,
          detail: sub.detail ? rawForDetail : null,
        };
      }
    }
  }

  // 3. 中文前缀 + 冒号 + 尾段（如 “验证失败：fetch failed”、“上游返回 HTTP 502：Bad Gateway”、“站点 #1: ECONNREFUSED”）
  // ASCII 冒号后必须有空白，避免误拆 http://、host:8080、re:^foo 或 provider:model。
  const colonMatch = /^([^:：\n]*[\u3400-\u9fff][^:：\n]*?)\s*(?:(：)\s*|(:)\s+)([\s\S]+)$/.exec(trimmed);
  if (colonMatch) {
    const prefix = colonMatch[1]!.trim();
    const isAsciiColon = Boolean(colonMatch[3]);
    const tail = colonMatch[4]!.trim();
    const prefixStatus = extractStatusFromText(prefix);
    const sub = localizeSegmentZh(tail, rawForDetail, {
      status: prefixStatus ?? ctx.status,
      omitStatusSuffix: prefixStatus !== null,
      isUpstreamContext: true,
    });
    const joiner = isAsciiColon ? ': ' : '：';
    return {
      text: `${prefix}${joiner}${sub.text}`,
      detail: sub.detail ? rawForDetail : null,
    };
  }

  // 4. 英文原因后面接着中文建议（如 “HTTP 401: Unauthorized，请重新绑定账号”）
  const commaIndex = trimmed.indexOf('，');
  if (commaIndex > 0 && !HAS_HAN_RE.test(trimmed.slice(0, commaIndex))) {
    const sub = localizePureEnglishSegment(trimmed.slice(0, commaIndex).trim(), rawForDetail, ctx);
    return { text: `${sub.text}${trimmed.slice(commaIndex)}`, detail: sub.detail ? rawForDetail : null };
  }

  // 5. 英文条目标签 + 冒号 + 中文尾段（如 “My Relay: 凭据已失效”）
  const asciiLabelWithZhTail = /^([^:：\n]{1,40})\s*:\s+([\s\S]*[\u3400-\u9fff][\s\S]*)$/.exec(trimmed);
  if (asciiLabelWithZhTail) {
    const label = asciiLabelWithZhTail[1]!.trim();
    const tail = asciiLabelWithZhTail[2]!.trim();
    const sub = localizeSegmentZh(tail, rawForDetail, { ...ctx, isUpstreamContext: true });
    return { text: `${label}: ${sub.text}`, detail: sub.detail ? rawForDetail : null };
  }

  return { text: trimmed, detail: null };
}

function localizeZh(raw: string, status: number | null): LocalizedSegment {
  const trimmed = raw.trim();
  if (!trimmed) return { text: '', detail: null };

  if (trimmed.includes('；')) {
    const segments = trimmed.split('；');
    let hasUnrecognized = false;
    const localized = segments.map((segment) => {
      if (!segment.trim()) return segment;
      const sub = localizeSegmentZh(segment, trimmed, {
        status,
        omitStatusSuffix: false,
        isUpstreamContext: false,
      });
      if (sub.detail !== null) hasUnrecognized = true;
      return sub.text;
    });
    return { text: localized.join('；'), detail: hasUnrecognized ? trimmed : null };
  }

  if (HAS_HAN_RE.test(trimmed) && trimmed.includes('\n')) {
    const lines = trimmed.split('\n');
    let hasUnrecognized = false;
    const localized = lines.map((line) => {
      if (!line.trim()) return line;
      const sub = localizeSegmentZh(line, trimmed, {
        status,
        omitStatusSuffix: false,
        isUpstreamContext: false,
      });
      if (sub.detail !== null) hasUnrecognized = true;
      return sub.text;
    });
    return { text: localized.join('\n'), detail: hasUnrecognized ? trimmed : null };
  }

  return localizeSegmentZh(trimmed, trimmed, {
    status,
    omitStatusSuffix: false,
    isUpstreamContext: false,
  });
}

/**
 * 将错误对象或错误文本转换为当前界面语言下的用户可读提示。
 * - 中文界面：已知系统/上游英文换中文，夹在汉字中的英文只换那一段，不认识的英文提示无法识别并保留原文。
 * - 英文界面：原文本来是英文的显示原文，中文走现有 i18n 词条翻译。
 */
export function formatErrorDisplay(
  input: unknown,
  options: ErrorLocalizationOptions,
): LocalizedError {
  if (input === null || input === undefined) return { text: '', detail: null };

  const status = extractStatus(input, options.status);
  const raw = isZodErrorObject(input)
    ? ZOD_INPUT_ERROR_MESSAGE
    : input instanceof Error
      ? input.message
      : typeof input === 'string'
        ? input
        : typeof input === 'object' && 'message' in input && typeof (input as { message?: unknown }).message === 'string'
          ? (input as { message: string }).message
          : '';

  const trimmed = raw.trim();
  if (!trimmed) return { text: '', detail: null };

  const normalized = looksLikeZodIssuesJson(trimmed) ? ZOD_INPUT_ERROR_MESSAGE : trimmed;

  if (options.language === 'en') {
    if (!HAS_HAN_RE.test(normalized)) {
      return { text: normalized, detail: null };
    }
    const translate = options.translate ?? ((text: string) => text);
    // 账号和站点是用户起的名称，只翻译后面的原因。
    const record = LOG_RECORD_RE.exec(normalized);
    if (record && /:\s+$/.test(record[1]!)) {
      return { text: `${record[1]!}${translate(record[2]!)}`, detail: null };
    }
    return { text: translate(normalized), detail: null };
  }

  const { text, detail } = localizeZh(normalized, status);
  return { text, detail };
}

/** 只返回展示文案，适用于浮动提示、title、aria-label 等空间有限的位置。 */
export function formatErrorText(
  input: unknown,
  options: ErrorLocalizationOptions,
): string {
  return formatErrorDisplay(input, options).text;
}

/** 签到、事件这类记录的说明。成功的说明不是报错，中文界面原样显示，不套用“无法识别的错误”。 */
export function formatRecordMessage(
  message: string,
  options: ErrorLocalizationOptions & { failed: boolean },
): string {
  if (!options.failed && options.language === 'zh') return message;
  return formatErrorText(message, options);
}
