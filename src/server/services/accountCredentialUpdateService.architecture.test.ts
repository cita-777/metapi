import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

describe('account credential mutation ownership', () => {
  it('keeps OpenRouter key references and upstream requests behind the token route', () => {
    const routes = readFileSync(resolve('src/server/routes/api/accountTokens.ts'), 'utf8');
    const handler = routes.slice(routes.indexOf("'/api/account-tokens/openrouter'"), routes.indexOf("'/api/account-tokens/:id/reassign'"));
    expect(handler).toContain('manageOpenRouterKeys(');
    expect(handler).not.toMatch(/\b(?:db|adapter)\.|accessToken|\.hash/);
    const service = readFileSync(resolve('src/server/services/openRouterKeyManagement.ts'), 'utf8');
    expect(service).not.toMatch(/from ['"][^'"]*(?:fastify|\/routes\/)|\bfetch\(/);
    const panel = readFileSync(resolve('src/web/components/OpenRouterKeys.tsx'), 'utf8');
    expect(panel).not.toMatch(/\b(?:accessToken|hash|Authorization)\b|\bfetch\(/);
  });

  it('keeps Session verification and persistence in services shared by PUT and rebind', () => {
    const routes = readFileSync(resolve('src/server/routes/api/accounts.ts'), 'utf8');
    const rebind = routes.slice(routes.indexOf('"/api/accounts/:id/rebind-session"'), routes.indexOf('// Add an account'));
    expect(rebind).toContain('updateAccountSessionCredentials(');
    expect(rebind).not.toMatch(/adapter\.verifyToken|\.update\(schema\.accounts\)/);
    expect(routes.slice(routes.indexOf('// Update an account'))).toContain('updateAccountSessionCredentials(');
    const service = readFileSync(resolve('src/server/services/accountCredentialUpdateService.ts'), 'utf8');
    expect(service).not.toMatch(/from ['"][^'"]*(?:fastify|\/routes\/)/);
    expect(service).toContain('commitVerifiedAccountIdentity(');
    expect(service).toContain('applyAccountUpdateWorkflow(');
  });
});
