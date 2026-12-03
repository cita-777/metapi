import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

describe('account login ownership', () => {
  it('delegates login and identity persistence to the workflow', () => {
    const route = readFileSync('src/server/routes/api/accounts.ts', 'utf8');
    const login = route.slice(route.indexOf('// Login to a site'), route.indexOf('// Verify credentials'));
    expect(login).toContain('parseAccountLoginPayload');
    expect(login).toContain('loginAndPersistAccount');
    expect(login).not.toMatch(/db\.(?:insert|update|select)|adapter\.login|encryptAccountPassword/);
    const service = readFileSync('src/server/services/accountLoginWorkflow.ts', 'utf8');
    expect(service).not.toMatch(/from\s+['"][^'"]*routes\//);
  });
});
