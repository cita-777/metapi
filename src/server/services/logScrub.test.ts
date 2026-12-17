import { afterEach, describe, expect, it } from 'vitest';
import { config } from '../config.js';
import { defaultRedactionSettings } from '../shared/redaction/index.js';
import { scrubLogJson, scrubLogText } from './logScrub.js';

afterEach(() => {
  config.redaction = defaultRedactionSettings();
});

describe('log scrubbing', () => {
  it('removes personal data, not only secrets, with masking switched off', () => {
    config.redaction = defaultRedactionSettings();
    const out = scrubLogText('mail rina.k@fastmail.com. key sk-proj-abcdEFGH1234ijklMNOP5678qrst');
    expect(out).not.toContain('rina.k@fastmail.com');
    expect(out).not.toContain('sk-proj-');
    expect(out).toContain('[REDACTED:EMAIL]');
    expect(out).toContain('[REDACTED:API_KEY]');
  });

  it('removes phone numbers and identity numbers too', () => {
    const out = scrubLogJson(JSON.stringify({
      note: 'call 13800138000, id 11010519491231002X',
    }));
    expect(out).not.toContain('13800138000');
    expect(out).not.toContain('11010519491231002X');
  });

  it('removes the words the user asked to mask, even while masking is off', () => {
    config.redaction = { ...defaultRedactionSettings(), enabled: false, redactWords: ['Nightjar'] };
    const out = scrubLogText('project Nightjar ships tonight');
    expect(out).not.toContain('Nightjar');
  });

  it('still blanks a secret-named field outright', () => {
    const out = scrubLogJson(JSON.stringify({ authorization: 'Bearer whatever', api_key: 'abc' }));
    expect(out).toContain('[REDACTED]');
    expect(out).not.toContain('whatever');
  });
});
