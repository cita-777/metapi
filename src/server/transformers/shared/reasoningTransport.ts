const PROVIDER_PREFIX = 'metapi';

const ANTHROPIC_REASONING_SIGNATURE_PREFIX = `${PROVIDER_PREFIX}:anthropic-signature:`;
const OPENAI_ENCRYPTED_REASONING_PREFIX = `${PROVIDER_PREFIX}:openai-encrypted-reasoning:`;

function stripPrefix(value: string, prefix: string): string | null {
  return value.startsWith(prefix) ? value.slice(prefix.length) : null;
}

export function decodeAnthropicReasoningSignature(signature: string | null | undefined): string | null {
  if (!signature) return null;
  return stripPrefix(signature, ANTHROPIC_REASONING_SIGNATURE_PREFIX);
}

export function decodeOpenAiEncryptedReasoning(signature: string | null | undefined): string | null {
  if (!signature) return null;
  return stripPrefix(signature, OPENAI_ENCRYPTED_REASONING_PREFIX);
}

export function cleanAnthropicReasoningSignature(value: unknown): string | null {
  const raw = typeof value === 'string' ? value.trim() : '';
  if (!raw) return null;
  const decoded = decodeAnthropicReasoningSignature(raw);
  if (decoded) return decoded;
  if (raw.startsWith('metapi:')) return null;
  return raw;
}
