import { describe, expect, it } from 'vitest';
import {
  buildOauthIdentityBackfillPatch,
  buildOauthInfo,
  buildOauthInfoFromAccount,
  buildStoredOauthStateFromAccount,
  getOauthInfoFromAccount,
  getOauthInfoFromExtraConfig,
} from './oauthAccount.js';

const quota = {
  status: 'supported',
  source: 'official',
  windows: { fiveHour: { supported: true }, sevenDay: { supported: false } },
} as const;

describe('oauth account identity helpers', () => {
  it('prefers structured oauth provider/accountKey/projectId columns while preserving a legacy accountId', () => {
    const oauth = getOauthInfoFromAccount({
      oauthProvider: 'antigravity',
      oauthAccountKey: 'structured-user@example.com',
      oauthProjectId: 'structured-project',
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          accountKey: 'json-user',
          projectId: 'json-project',
          refreshToken: 'refresh-token',
          quota: { status: 'supported' },
        },
      }),
    });

    expect(oauth).toEqual(expect.objectContaining({
      provider: 'antigravity',
      accountId: 'json-user',
      accountKey: 'structured-user@example.com',
      projectId: 'structured-project',
      refreshToken: 'refresh-token',
      quota: { status: 'supported' },
    }));
  });

  it('falls back to extraConfig metadata when structured columns are absent', () => {
    const oauth = getOauthInfoFromAccount({
      oauthProvider: null,
      oauthAccountKey: null,
      oauthProjectId: null,
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          accountKey: 'json-user',
          projectId: 'json-project',
          refreshToken: 'refresh-token',
        },
      }),
    });

    expect(oauth).toEqual(expect.objectContaining({
      provider: 'codex',
      accountId: 'json-user',
      accountKey: 'json-user',
      projectId: 'json-project',
      refreshToken: 'refresh-token',
    }));
  });

  it('reads oauth metadata when extraConfig is already a parsed object', () => {
    const oauth = getOauthInfoFromAccount({
      oauthProvider: null,
      oauthAccountKey: null,
      oauthProjectId: null,
      extraConfig: {
        oauth: {
          provider: 'codex',
          accountKey: 'json-user',
          projectId: 'json-project',
          refreshToken: 'refresh-token',
        },
      },
    });

    expect(oauth).toEqual(expect.objectContaining({
      provider: 'codex',
      accountId: 'json-user',
      accountKey: 'json-user',
      projectId: 'json-project',
      refreshToken: 'refresh-token',
    }));
  });

  it('reconstructs oauth runtime state from extraConfig even when identity fields are stripped', () => {
    const oauth = getOauthInfoFromAccount({
      oauthProvider: 'antigravity',
      oauthAccountKey: 'structured-user@example.com',
      oauthProjectId: 'structured-project',
      extraConfig: JSON.stringify({
        oauth: {
          email: 'structured-user@example.com',
          refreshToken: 'refresh-token',
          modelDiscoveryStatus: 'healthy',
        },
      }),
    });

    expect(oauth).toEqual(expect.objectContaining({
      provider: 'antigravity',
      accountId: 'structured-user@example.com',
      accountKey: 'structured-user@example.com',
      projectId: 'structured-project',
      email: 'structured-user@example.com',
      refreshToken: 'refresh-token',
      modelDiscoveryStatus: 'healthy',
    }));
  });

  it('preserves legacy accountId when structured oauthAccountKey differs', () => {
    const oauth = getOauthInfoFromAccount({
      oauthProvider: 'codex',
      oauthAccountKey: 'structured-account-key',
      oauthProjectId: null,
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          accountId: 'legacy-account-id',
          accountKey: 'legacy-account-key',
          refreshToken: 'refresh-token',
        },
      }),
    });

    expect(oauth).toEqual(expect.objectContaining({
      provider: 'codex',
      accountId: 'legacy-account-id',
      accountKey: 'structured-account-key',
      refreshToken: 'refresh-token',
    }));
  });

  it('旧版 Codex 连接从 idToken 补齐账号 ID，显式 ID 优先，解析失败时沿用连接键', () => {
    const payload = Buffer.from(JSON.stringify({
      'https://api.openai.com/auth': { chatgpt_account_id: 'acct-real' },
    })).toString('base64url');
    const idToken = `header.${payload}.signature`;
    const read = (oauth: Record<string, unknown>, provider = 'codex') => getOauthInfoFromAccount({
      oauthProvider: provider, oauthAccountKey: 'alias', extraConfig: { oauth },
    });
    expect(read({ idToken })).toMatchObject({ accountKey: 'alias', accountId: 'acct-real' });
    expect(read({ idToken, provider: 'codex', accountKey: 'alias' })?.accountId).toBe('acct-real');
    expect(read({ idToken, accountId: 'explicit' })?.accountId).toBe('explicit');
    expect(read({ idToken: 'bad.token.value' })?.accountId).toBe('alias');
    expect(read({ idToken }, 'claude')?.accountId).toBe('alias');
  });

  it('builds patched oauth state from structured identity columns and current runtime state', () => {
    const oauth = buildOauthInfoFromAccount({
      oauthProvider: 'codex',
      oauthAccountKey: 'structured-account',
      oauthProjectId: 'structured-project',
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          refreshToken: 'refresh-token',
          modelDiscoveryStatus: 'healthy',
        },
      }),
    }, {
      quota,
    });

    expect(oauth).toEqual(expect.objectContaining({
      provider: 'codex',
      accountId: 'structured-account',
      accountKey: 'structured-account',
      projectId: 'structured-project',
      refreshToken: 'refresh-token',
      modelDiscoveryStatus: 'healthy',
      quota,
    }));
  });

  it.each(['structured-account', 'json-account'])('保存 Codex 状态只额外保留与连接键不同的账号 ID（%s）', (accountId) => {
    const oauth = buildStoredOauthStateFromAccount({
      oauthProvider: 'codex',
      oauthAccountKey: 'structured-account',
      oauthProjectId: 'structured-project',
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          accountId,
          accountKey: 'json-account',
          projectId: 'json-project',
          refreshToken: 'refresh-token',
          modelDiscoveryStatus: 'healthy',
        },
      }),
    }, {
      quota,
    });

    expect(oauth).toEqual({
      ...(accountId === 'json-account' ? { accountId } : {}),
      refreshToken: 'refresh-token',
      modelDiscoveryStatus: 'healthy',
      quota,
    });
  });

  it('builds a structured identity backfill patch from legacy oauth metadata only for missing columns', () => {
    expect(buildOauthIdentityBackfillPatch({
      oauthProvider: null,
      oauthAccountKey: null,
      oauthProjectId: null,
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          accountKey: 'legacy-account',
          projectId: 'legacy-project',
          refreshToken: 'refresh-token',
        },
      }),
    })).toEqual({
      oauthProvider: 'codex',
      oauthAccountKey: 'legacy-account',
      oauthProjectId: 'legacy-project',
    });

    expect(buildOauthIdentityBackfillPatch({
      oauthProvider: 'codex',
      oauthAccountKey: 'structured-account',
      oauthProjectId: null,
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'legacy-provider-ignored',
          accountKey: 'legacy-account-ignored',
          projectId: 'legacy-project',
          refreshToken: 'refresh-token',
        },
      }),
    })).toEqual({
      oauthProjectId: 'legacy-project',
    });
  });

  it('reads codex oauth info from parsed extra config objects', () => {
    const extraConfig = {
      oauth: {
        provider: 'codex',
        accountKey: 'chatgpt-account-123',
        refreshToken: 'refresh-token',
      },
    };

    expect(getOauthInfoFromExtraConfig(extraConfig)).toEqual(expect.objectContaining({
      provider: 'codex',
      accountId: 'chatgpt-account-123',
      accountKey: 'chatgpt-account-123',
      refreshToken: 'refresh-token',
    }));
  });

  it('builds codex oauth info from parsed extra config objects', () => {
    const oauth = buildOauthInfo({
      oauth: {
        provider: 'codex',
        accountKey: 'chatgpt-account-123',
        refreshToken: 'refresh-token',
      },
    });

    expect(oauth).toEqual(expect.objectContaining({
      provider: 'codex',
      accountId: 'chatgpt-account-123',
      accountKey: 'chatgpt-account-123',
      refreshToken: 'refresh-token',
    }));
  });
});
