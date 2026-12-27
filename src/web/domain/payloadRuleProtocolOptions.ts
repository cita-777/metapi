export const PAYLOAD_RULE_PROTOCOL_OPTIONS: Array<{ value: string; label: string }> = [
  { value: '', label: '全部平台' },
  { value: 'codex', label: 'Codex' },
  { value: 'sub2api', label: 'Sub2API' },
  { value: 'openrouter', label: 'OpenRouter' },
  { value: 'orcarouter', label: 'OrcaRouter' },
  { value: 'cheaperinference', label: 'Cheaper Inference' },
  { value: 'nodecode', label: 'Nodecode' },
  { value: 'trustedrouter', label: 'TrustedRouter' },
  { value: 'new-api', label: 'New API' },
  { value: 'cliproxyapi', label: 'CLIProxyAPI' },
  { value: 'openai', label: 'OpenAI' },
  { value: 'claude', label: 'Claude' },
  { value: 'gemini', label: 'Gemini' },
  { value: 'antigravity', label: 'Antigravity' },
];

/** 保留历史规则和 JSON 写入的协议值，仅在编辑对应规则时提供该选项。 */
export function payloadRuleProtocolOptions(protocol: string) {
  if (PAYLOAD_RULE_PROTOCOL_OPTIONS.some((option) => option.value === protocol)) return PAYLOAD_RULE_PROTOCOL_OPTIONS;
  const label = protocol.toLowerCase() === 'anyrouter' ? 'AnyRouter' : protocol;
  return [...PAYLOAD_RULE_PROTOCOL_OPTIONS, { value: protocol, label, translate: false }];
}
