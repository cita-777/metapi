import { detectCodexOfficialClientApp } from '../../shared/codexClientFamily.js';
import { describe, expect, it } from 'vitest';

describe('detectCodexOfficialClientApp', () => {
  it('returns null for missing or empty headers', () => {
    expect(detectCodexOfficialClientApp()).toBeNull();
    expect(detectCodexOfficialClientApp({})).toBeNull();
  });

  it('detects official Codex clients from originator prefixes', () => {
    expect(detectCodexOfficialClientApp({
      originator: 'codex_exec',
    })).toEqual({
      clientAppId: 'codex_exec',
      clientAppName: 'Codex Exec',
      originator: 'codex_exec',
    });
  });

  it('detects official Codex clients from user-agent prefixes', () => {
    expect(detectCodexOfficialClientApp({
      'user-agent': 'Mozilla/5.0 codex_chatgpt_desktop/1.2.3',
    })).toEqual({
      clientAppId: 'codex_chatgpt_desktop',
      clientAppName: 'Codex Desktop',
      originator: 'codex_chatgpt_desktop',
    });
  });

  it('matches headers case-insensitively and from header arrays', () => {
    expect(detectCodexOfficialClientApp({
      originator: 'CODEX_EXEC',
    })).toEqual({
      clientAppId: 'codex_exec',
      clientAppName: 'Codex Exec',
      originator: 'codex_exec',
    });
    expect(detectCodexOfficialClientApp({
      'user-agent': 'Mozilla/5.0 CODEX_chatgpt_desktop/1.2',
    })).toEqual({
      clientAppId: 'codex_chatgpt_desktop',
      clientAppName: 'Codex Desktop',
      originator: 'codex_chatgpt_desktop',
    });
    expect(detectCodexOfficialClientApp({
      'user-agent': ['Mozilla/5.0', 'codex_chatgpt_desktop/1.2'],
    })).toEqual({
      clientAppId: 'codex_chatgpt_desktop',
      clientAppName: 'Codex Desktop',
      originator: 'codex_chatgpt_desktop',
    });
    expect(detectCodexOfficialClientApp({
      originator: ['ignored', 'other-client'],
    })).toBeNull();
  });

  it('returns null for non-official Codex clients', () => {
    expect(detectCodexOfficialClientApp({
      'user-agent': 'OpenClaw/1.0',
    })).toBe(null);
  });
});
