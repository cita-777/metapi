import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

describe('proxy tester adapter', () => {
  it('delegates transport to the service and never consumes quota or global admission in the outer API', () => {
    const route = readFileSync(new URL('./test.ts', import.meta.url), 'utf8');
    const service = readFileSync(new URL('../../services/proxyTestService.ts', import.meta.url), 'utf8');
    expect(route).toContain("from '../../services/proxyTestService.js'");
    expect(route).not.toMatch(/\bfetch\(|buildUpstreamRequestInit|createDefaultHeadersForPath/);
    expect(route + service).not.toMatch(/consumeManagedKeyRequest|createLogicalRequestLifecycle/);
    expect(service).toContain('getDownstreamApiKeyById(envelope.downstreamKeyId)');
  });
});
