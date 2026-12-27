import { describe, expect, it } from 'vitest';
import { PAYLOAD_RULE_PROTOCOL_OPTIONS } from './settings/payloadRuleProtocolOptions.js';

describe('payload rule platform options', () => {
  it('includes non-codex upstream platforms that payload rules can match in production routing', () => {
    const values = PAYLOAD_RULE_PROTOCOL_OPTIONS.map((option) => option.value);

    expect(values).toEqual([
      '',
      'codex',
      'sub2api',
      'openrouter',
      'orcarouter',
      'cheaperinference',
      'nodecode',
      'trustedrouter',
      'new-api',
      'cliproxyapi',
      'openai',
      'claude',
      'gemini',
      'antigravity',
    ]);
  });
});
