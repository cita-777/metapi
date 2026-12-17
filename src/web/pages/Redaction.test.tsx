import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create, type ReactTestInstance } from 'react-test-renderer';

import RedactionPage from './Redaction.js';

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    getRedactionRecords: vi.fn(),
    getRedactionSummary: vi.fn(),
  },
}));

vi.mock('../api.js', () => ({ api: apiMock }));

function textOf(node: ReactTestInstance): string {
  return (node.children || []).map((child) => (typeof child === 'string' ? child : textOf(child))).join('');
}

async function renderPage() {
  let renderer: ReturnType<typeof create> | null = null;
  await act(async () => {
    renderer = create(<RedactionPage />);
    await Promise.resolve();
    await Promise.resolve();
  });
  return renderer!;
}

describe('privacy masking observability page', () => {
  beforeEach(() => {
    apiMock.getRedactionRecords.mockReset();
    apiMock.getRedactionSummary.mockReset();
  });

  it('shows the summary, the record and both sides on expand', async () => {
    apiMock.getRedactionRecords.mockResolvedValue({
      records: [{
        id: 1,
        createdAt: '2026-12-16 10:00:00',
        downstreamPath: '/v1/chat/completions',
        modelRequested: 'gpt-4o-mini',
        siteName: 'relay',
        agent: null,
        clientKind: 'openai',
        masked: 2,
        blocked: false,
        values: [{ p: '{{API_KEY_abcdefgh}}', k: 'API_KEY', b: 'rule', h: 'sk-', l: 41, n: 2, a: '' }],
        maskedText: 'key {{API_KEY_abcdefgh}}',
        restoredText: 'key sk-proj-abcdEFGH1234ijklMNOP5678qrst',
      }],
    });
    apiMock.getRedactionSummary.mockResolvedValue({
      days: 7,
      requests: 1,
      values: 2,
      blockedRequests: 0,
      byKind: [{ kind: 'API_KEY', values: 2, requests: 1 }],
      byFinder: [{ by: 'rule', values: 1 }],
      bySite: [{ site: 'relay', values: 1, requests: 1 }],
    });

    const renderer = await renderPage();
    const text = textOf(renderer.root);
    expect(text).toContain('脱敏观测');
    expect(text).toContain('gpt-4o-mini');
    expect(text).toContain('/v1/chat/completions');

    const buttons = renderer.root.findAll((n) => typeof n.type === 'string' && n.type === 'button');
    await act(async () => {
      buttons[0].props.onClick();
    });
    const expanded = textOf(renderer.root);
    expect(expanded).toContain('厂商实际收到');
    expect(expanded).toContain('{{API_KEY_abcdefgh}}');
    expect(expanded).toContain('sk-proj-abcdEFGH1234ijklMNOP5678qrst');
  });

  it('renders an empty state when nothing was masked', async () => {
    apiMock.getRedactionRecords.mockResolvedValue({ records: [] });
    apiMock.getRedactionSummary.mockResolvedValue({
      days: 7, requests: 0, values: 0, blockedRequests: 0, byKind: [], byFinder: [], bySite: [],
    });
    const renderer = await renderPage();
    expect(textOf(renderer.root)).toContain('还没有脱敏记录');
  });
});
