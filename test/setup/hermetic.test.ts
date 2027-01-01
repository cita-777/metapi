import { statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname } from 'node:path';
import { expect, inject, it } from 'vitest';
import { config } from '../../src/server/config.js';

it('isolates credentials and storage before server configuration loads', () => {
  expect(process.env.OPENAI_HERMETIC_SENTINEL).toBeUndefined();
  for (const name of [
    'ANTHROPIC_BASE_URL', 'GEMINI_API_KEY', 'OTHER_API_KEY', 'AUTH_TOKEN', 'ACCOUNT_CREDENTIAL_SECRET',
    'DB_URL', 'METAPI_RELEASE_ROOT', 'UPDATE_CENTER_RUNTIME_DIR',
  ]) {
    expect(process.env[name], name).toBeUndefined();
  }
  expect(config.dbUrl).toBe('');
  expect(config.updateCenterRuntimeDir).toBe('');
  expect(config.dataDir).toBe(process.env.DATA_DIR);
  const root = inject('hermeticRoot');
  expect(dirname(root)).toBe(tmpdir());
  expect(dirname(config.dataDir)).toBe(root);
  expect(statSync(config.dataDir).isDirectory()).toBe(true);
});
