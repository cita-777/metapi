import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

describe('account credential mutation ownership', () => {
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
